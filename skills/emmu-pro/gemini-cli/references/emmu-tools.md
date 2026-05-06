# EMMU Tool Reference

All tools live in `core/emmu/tools.py` and are exposed via `scripts/mcp_emmu_server.py`.

---

## Knowledge & Workspace

| Tool | Signature | Notes |
|------|-----------|-------|
| `search_skills_knowledge` | `(query: str)` | Searches internal cybersecurity playbooks |
| `init_mission_workspace` | `(mission_name: str)` | Idempotent — returns path, preserves existing data |
| `record_achievement` | `(category, title, description)` | category: `Solved\|Found\|Did` |
| `record_writeup` | `(title, subtitle, content, image_url)` | Publishes to portal; content supports KaTeX + UML |

---

## Notifications

| Tool | Key Parameters | Notes |
|------|---------------|-------|
| `notify_user` | `message, severity="info"` | Telegram/registered channel |
| `notify_discord` | `message, channel_id, thread_id, thread_name, create_thread=False, severity="info"` | thread_id takes priority; Discord bot token required |

---

## Web Bug Bounty

| Tool | Signature | Notes |
|------|-----------|-------|
| `get_active_targets` | `()` | Returns all web targets with ID, domain, phase, progress, finding count |
| `start_target_scan` | `(domain: str)` | Strips protocol; resets existing target if not scanning |
| `get_target_details` | `(target_id: str)` | Full state: subdomains, endpoints, ips, params, findings |
| `add_target_finding` | `(target_id, severity, name, description)` | severity: Critical/High/Medium/Low/Info; scope-checks embedded URLs; auto-routes to mobile if target_type==mobile |
| `add_target_subdomain` | `(target_id, subdomain, is_live=False, source="ai_agent")` | is_live=True if confirmed live |
| `add_target_endpoint` | `(target_id, endpoint)` | Full path or URL |
| `add_target_secret` | `(target_id, secret)` | Redacted or full credential string |
| `update_target_status` | `(target_id, phase, step, progress: int)` | progress 0-100 |

---

## Mobile Bug Bounty

| Tool | Signature | Notes |
|------|-----------|-------|
| `get_mobile_targets` | `()` | Returns all mobile targets |
| `start_mobile_scan` | `(package_name, apk_path=None)` | Downloads APK if no path provided |
| `save_mobile_target_finding` | `(target_id, category, title, markdown, severity="Info", summary="", status="CONFIRMED", file="", line=0, finding_id="")` | Primary AI vuln path; supports markdown + file/line |
| `get_mobile_lab_status` | `(target_id)` | Returns current runtime status, profile, active tool, live-view mode, and last heartbeat |
| `start_mobile_lab` | `(target_id)` | Starts the selected mobile runtime profile: `redroid`, `usb_device`, or legacy docker-android |
| `stop_mobile_lab` | `(target_id)` | Stops or detaches the active mobile runtime |
| `mobile_adb_command` | `(target_id, command, capture_output=True)` | Runs ADB against the active runtime or attached phone |
| `mobile_get_screen_size` | `(target_id)` | Returns pixel dimensions: `{"width": 1080, "height": 2400, "scale": 1.0}` |
| `mobile_get_orientation` | `(target_id)` | Returns `portrait` or `landscape` |
| `mobile_set_orientation` | `(target_id, orientation)` | `orientation`: portrait | landscape |
| `mobile_list_apps` | `(target_id)` | Lists all launcher apps with package names |
| `mobile_list_elements_on_screen` | `(target_id)` | Returns JSON list of UI elements with coordinates, text, and labels |
| `mobile_click_by_selector` | `(target_id, text=None, resource_id=None, class_name=None, description=None, index=0, timeout=10.0)` | Clicks element by high-level selector |
| `mobile_wait_for_element` | `(target_id, text=None, resource_id=None, class_name=None, description=None, timeout=15.0)` | Waits for element visibility |
| `mobile_drag` | `(target_id, x1, y1, x2, y2, duration_ms=500)` | Drag and drop simulation |
| `mobile_click_on_screen_at_coordinates` | `(target_id, x: int, y: int)` | Sends a tap event to specific coordinates |
| `mobile_double_tap_on_screen` | `(target_id, x: int, y: int)` | Sends two rapid tap events |
| `mobile_long_press_on_screen_at_coordinates` | `(target_id, x: int, y: int, duration_ms: int = 1000)` | Simulates a long press |
| `mobile_swipe_on_screen` | `(target_id, direction: str, x: int = None, y: int = None, distance: int = 400)` | direction: `up\|down\|left\|right` |
| `mobile_type_keys` | `(target_id, text: str, submit: bool = False)` | Types text; `submit=True` sends ENTER |
| `mobile_open_url` | `(target_id, url: str)` | Opens URL via VIEW intent |
| `mobile_start_screen_recording` | `(target_id, output: str = "", time_limit: int = 180)` | Starts .mp4 capture to lab artifacts |
| `mobile_stop_screen_recording` | `(target_id)` | Finalizes recording and returns artifact path |
| `mobile_app_action` | `(target_id, action, value="", extra="")` | Legacy dispatcher: install, uninstall, launch, force-stop, clear-data, tap, text, swipe, screenshot, etc. |
| `mobile_frida_command` | `(target_id, action, script_path="", package_name="")` | Frida status, ps, spawn, attach, and script execution helpers |
| `mobile_collect_artifact` | `(target_id, artifact_type)` | Collects screenshots, UI XML, logcat, and package/runtime evidence into the workspace |
| `get_mobile_ai_informations` | `(target_id)` | Returns structured exploit drafts, Frida notes, and runtime validation records |
| `save_mobile_ai_information` | `(target_id, title, summary="", markdown="", status="DRAFT", exploit_path="", exploit_command="", finding_id="", category="", file="", line=0, information_id="")` | Saves unconfirmed or exploit-tracking mobile AI work before it becomes a confirmed finding |
| `get_mobile_patterns` | `()` | Returns CATEGORIES dict with all detection regexes |
| `add_mobile_pattern` | `(category_id, pattern_id, regex, description)` | Persists to patterns.py immediately |

**Mobile severity values:** `Info | Low | Medium | High | Critical`
**Mobile status values:** `CONFIRMED | POTENTIAL | FALSE_POSITIVE`

**Storage separation (never mix):**
- `mobile_findings` → automated scanner recon output
- `mobile_vulnerabilities` → `save_mobile_target_finding()` AI outputs only
- `mobile_ai_runtime` → runtime state for dashboard live-view/status controls
- `mobile_ai_events` → operator-facing activity stream mirrored into target logs

---

## Platform Intelligence (Bug Bounty Programs)

| Tool | Signature | Notes |
|------|-----------|-------|
| `get_hackerone_programs` | `()` | Full JSON: scopes, bounty, stats, participation |
| `get_hackerone_program_details` | `(handle: str)` | handle = slug, e.g. "yahoo" |
| `get_latest_bug_bounty_report` | `(program_name, platform="hackerone")` | Prefers HackerOne Hacker API; requires HACKERONE_USERNAME + HACKERONE_API_KEY |
| `get_intigriti_programs` | `()` | Use `program['id']` (GUID) for detail calls |
| `get_intigriti_program_details` | `(program_id: str)` | Returns version_id needed for scope |
| `get_intigriti_program_scope` | `(program_id, version_id)` | Get version_id from program details |

---

## Bug Bounty Reporting (Platform Submission Pipeline)

| Tool | Signature | Notes |
|------|-----------|-------|
| `generate_report` | `(title, platform, program_handle, vulnerability_information, severity_rating="medium", impact="", source_type="web", source_target_id="", finding_id="", weakness_id=None, structured_scope_id=None)` | Creates a DRAFT report stored in `workspace/reports/`. platform: `hackerone\|intigriti`. severity: `none\|low\|medium\|high\|critical`. source_type: `web\|mobile\|oec` |
| `stage_report` | `(report_id: str)` | Validates required fields (title, program_handle, vulnerability_information) and promotes `draft` → `staged` |
| `list_reports` | `(status="", platform="", source_type="", limit=20)` | Lists reports with optional filters. status: `draft\|staged\|submitted\|failed` |
| `get_report_detail` | `(report_id: str)` | Full report JSON with all fields |
| `update_report` | `(report_id, title="", vulnerability_information="", impact="", severity_rating="", program_handle="", platform="")` | Patch-style: only non-empty fields updated. Cannot edit submitted reports |
| `delete_report` | `(report_id: str)` | Deletes draft or staged reports only |
| `submit_report_to_platform` | `(report_id: str, confirm_send: bool = False)` | ⚠️ **HUMAN GATE** — `confirm_send` MUST be True, set by operator ONLY. HackerOne: API submission. Intigriti: returns formatted Markdown for manual submission |

**Report lifecycle:** `draft` → `staged` → `submitted` (or `failed`)

**Critical rules:**
- Agent CAN freely: create, stage, list, update, delete reports
- Agent MUST NEVER: call `submit_report_to_platform(confirm_send=True)`
- Reports persist as JSON files in `workspace/reports/`
- Always include `vulnerability_information` in Markdown format with Steps to Reproduce + PoC

### Reporting Input Schemas (Practical Contracts)

#### 1) `generate_report` payload contract
```json
{
  "title": "Reflected XSS via q parameter on /search",
  "platform": "hackerone",
  "program_handle": "target-program-slug",
  "vulnerability_information": "## Summary\n...\n## Steps to Reproduce\n...\n## Evidence\n...",
  "severity_rating": "high",
  "impact": "Session theft and account takeover risk",
  "source_type": "web",
  "source_target_id": "TGT-123",
  "finding_id": "finding-abc",
  "weakness_id": 79,
  "structured_scope_id": 123456
}
```

#### 2) `stage_report` payload contract
```json
{
  "report_id": "RPT-XXXXXXXXXXXX"
}
```

#### 3) `update_report` payload contract (patch-style)
```json
{
  "report_id": "RPT-XXXXXXXXXXXX",
  "vulnerability_information": "## Summary\n(updated)\n...",
  "impact": "Updated impact statement",
  "severity_rating": "critical"
}
```

### Required `vulnerability_information` sections
- `Summary`
- `Preconditions`
- `Steps to Reproduce`
- `PoC`
- `Evidence`
- `Artifacts`
- `Impact`
- `Mitigation`

### Evidence requirements
- Every confirmed report must reference saved artifacts under workspace paths.
- Screenshots must show trigger + result + impact.
- Command injection / command execution PoCs must include a terminal screenshot showing exploit command and resulting output.

### Templates
- Use `templates/system_propmts/REPORT_TEMPLATE.md` for structure.
- Use `templates/system_propmts/REPORT_TEMPLATE_EXAMPLE.md` as quality reference.

---

## Background Missions

| Tool | Signature | Notes |
|------|-----------|-------|
| `schedule_background_mission` | `(prompt, delay_minutes, interval_hours=0)` | delay=0 → immediate; interval>0 → recurring |
| `get_active_missions` | `()` | Shows pending/running/failed missions |

**Mission prompt rule:** Write maximally detailed prompts — the agent has zero other context when it runs.

---

## emmuOEC Campaigns

### Lifecycle

| Tool | Signature | Notes |
|------|-----------|-------|
| `list_emmuoec_campaigns` | `(status="", limit=20)` | status filter: Running/Completed/Paused/Error/Idle |
| `create_emmuoec_campaign` | `(name, repo_url="", workflow_mode="standard", workflow_loop_max=10, allowed_agent_ids=[], allowed_bridge_ids=[], operator_notes="", operator_instructions="", enable_docker_runtime=True, runtime_command="", discord_channel_id="", discord_verbose_threads=True, start=True)` | workflow_mode: standard/collaborative_swarm/single_bridge/emmuaterasu |
| `add_emmuoec_repo_artifact` | `(campaign_id, repo_url, start_if_idle=False)` | Attach additional repos |
| `start_emmuoec_campaign` | `(campaign_id)` | |
| `pause_emmuoec_campaign` | `(campaign_id)` | |
| `resume_emmuoec_campaign` | `(campaign_id)` | |
| `relaunch_emmuoec_campaign` | `(campaign_id, full_relaunch=False)` | full_relaunch=True clears workspace outputs |
| `delete_emmuoec_campaign` | `(campaign_id, confirm=False)` | confirm must be True |
| `update_emmuoec_campaign_settings` | `(campaign_id, name, workflow_mode, workflow_loop_max, ...)` | Patch-style: only non-empty fields updated |
| `append_emmuoec_campaign_note` | `(campaign_id, text, role="user")` | Adds to chat trail and log |

### Inspection

| Tool | Signature | Notes |
|------|-----------|-------|
| `get_emmuoec_campaign_details` | `(campaign_id, include_logs=False, include_workspace_context=True, log_tail_lines=120)` | |
| `get_emmuoec_campaign_logs` | `(campaign_id, tail_lines=120)` | |
| `get_emmuoec_workspace_context` | `(campaign_id)` | Synthesized summary |
| `get_emmuoec_campaign_tasks` | `(campaign_id, include_todos_only=False, limit=80)` | |

### Findings

| Tool | Signature | Notes |
|------|-----------|-------|
| `get_emmuoec_finding_details` | `(campaign_id, finding_id: int)` | Full finding with writeup + exploit state |
| `update_emmuoec_finding` | `(campaign_id, finding_id, title, severity, category, description, evidence, file_ref, writeup, affected_components, poc, impact, recommendation, status)` | All fields optional; empty fields skipped |
| `delete_emmuoec_finding` | `(campaign_id, finding_id, confirm=False)` | confirm must be True |

### Workspace & Exploits

| Tool | Signature | Notes |
|------|-----------|-------|
| `list_emmuoec_workspace_files` | `(campaign_id, path="")` | |
| `read_emmuoec_workspace_file` | `(campaign_id, path)` | |
| `save_emmuoec_finding_exploit` | `(campaign_id, finding_id, filename, content, command="")` | Saves exploit script to finding |
| `run_emmuoec_finding_exploit` | `(campaign_id, finding_id, command="", rel_cwd="", timeout_s=120)` | Executes and persists output |

---

## CTF

| Tool | Signature | Notes |
|------|-----------|-------|
| `list_ctf_events` | `()` | All registered events |
| `get_ctf_event_details` | `(event_id)` | Challenges, leaderboard, notifications |
| `get_ctf_event_runtime` | `(event_id)` | Coordinator status, active challenges |
| `get_ctf_challenge_logs` | `(challenge_id)` | Solver logs + status |
| `get_ctf_challenge_snapshot` | `(challenge_id)` | Workspace health, files, playbook, hints, tags, history |
| `get_ctf_solver_playbook` | `(challenge_id="", category="")` | Category-specific solve strategy |
| `get_ctf_solver_playbook_by_category` | `(category)` | Alias for schema-constrained callers |
| `solve_ctf_challenge` | `(challenge_id)` | Fire-and-forget solver |
| `start_ctf_event_autosolve` | `(event_id, max_concurrent_challenges=3, refresh_interval_s=30, retry_failed_after_s=900, solver_workflow="collaborative_swarm")` | Persistent autosolve loop |
| `stop_ctf_event_autosolve` | `(event_id)` | |
| `run_ctf_solver_command` | `(challenge_id, command, timeout_s=75)` | Runs in challenge workspace; detects flag candidates |
| `verify_flag` | `(challenge_id, flag, agent_id="solver")` | Validates format, tracks cooldowns, marks Solved on correct |
| `get_swarm_findings` | `(task_id, agent_id)` | Reads findings from other swarm agents |
| `broadcast_finding` | `(task_id, agent_id, finding)` | Shares discovery with swarm |
| `delete_ctf_event` | `(event_id)` | Deletes event, challenges, and all files |

**verify_flag behavior on correct:** sets `challenge.status = "Solved"`, stores flag, returns `"Correct! ... FLAG: <value>"`.

---

## MCP Exposure Debugging

When a tool is missing from MCP:

1. Is it imported and registered in `scripts/mcp_emmu_server.py`?
2. Does the proxy wrapper preserve `__signature__` and `__annotations__`?
3. Does Pydantic/FastMCP generate a valid JSON schema from the parameters?
4. Watch for `Optional[List[str]]` — these can break schema generation.
5. `KeyError: <param>` in registration = wrapper lost parameter annotations.
6. Only-no-arg tools registering = proxy wrapper issue, not tool body issue.
