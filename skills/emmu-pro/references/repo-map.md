# EMMU Repo Map

---

## Core Topology

```
emmu/
├── core/
│   ├── bugbounty/
│   │   ├── target_config.py      ← shared target config normalization for web/mobile AI settings
│   │   ├── report_store.py       ← REPORT_STORE: owns all bug bounty report lifecycle state
│   │   ├── web/
│   │   │   └── scanner/         ← 3-phase web scan pipeline
│   │   ├── mobile/
│   │   │   ├── ai_workflow.py   ← post-static autonomous mobile AI workflow
│   │   │   ├── lab_runtime.py   ← redroid/USB-device/legacy runtime manager
│   │   │   ├── patterns.py      ← detection regex DB (auto-edited by add_mobile_pattern)
│   │   │   └── ...              ← mobile pipeline, APK download/decompile
│   │   └── targets.py           ← TARGET_MANAGER: owns all target state
│   │
│   ├── emmu/
│   │   ├── tools.py             ← ALL agent-callable tools (1884 lines)
│   │   ├── achievements.py      ← ACHIEVEMENT_MANAGER
│   │   ├── writeups.py          ← WRITEUP_MANAGER
│   │   └── knowledge/
│   │       └── skills.py        ← search_skills() backend
│   │
│   ├── emmuOEC/
│   │   ├── manager.py           ← ANALYSIS_MANAGER: campaigns, findings, workspace, exploits
│   │   └── pipeline.py          ← ANALYSIS_PIPELINE: start/pause/resume/relaunch
│   │
│   ├── ctf/
│   │   ├── manager.py           ← CTF_MANAGER: events, challenges, solver, swarm, flags
│   │   ├── prompt_engine.py     ← solver prompt construction
│   │   └── playbooks.py         ← get_category_playbook()
│   │
│   ├── core/
│   │   ├── config.py            ← Config singleton
│   │   ├── database.py          ← SessionLocal, CTFEvent, CTFChallenge models
│   │   ├── notifications.py     ← NOTIFICATION_MANAGER: Discord + Telegram
│   │   ├── missions.py          ← MISSION_MANAGER: background task queue
│   │   └── workspace.py         ← WORKSPACE_MANAGER: mission file storage
│   │
│   └── ui.py                    ← Flask routes and UI API
│
├── integrations/
│   └── bugbounty/
│       ├── hackerone.py         ← HackerOneClient
│       └── Intigriti.py         ← IntigritiClient
│
├── scripts/
│   └── mcp_emmu_server.py       ← FastMCP wrapper over core.emmu.tools
│
└── templates/
    ├── system_propmts/
    │   ├── MOBILE_BUG_BOUNTY_INSTRUCTIONS.md
    │   ├── WEB_BUG_BOUNTY_INSTRUCTIONS.md
    │   ├── EMMU_OEC_CAMPAIGN_OPERATOR.md
    │   ├── REPORT_TEMPLATE.md
    │   └── REPORT_TEMPLATE_EXAMPLE.md
    └── ui/
        ├── targets.html              ← web target list
        ├── target_dashboard.html     ← web target detail
        ├── mobile.html               ← mobile target list
        └── target_dashboard_mobile.html  ← includes AI AGENT live monitor tab
```

---

## State Owners

| Manager | Module | Owns |
|---------|--------|------|
| `TARGET_MANAGER` | `core/bugbounty/targets.py` | Web/mobile targets, subdomains, endpoints, secrets, web findings, mobile AI findings, mobile runtime state, mobile AI events |
| `REPORT_STORE` | `core/bugbounty/report_store.py` | Bug bounty reports (draft, staged, submitted, failed), platform links, linking finding IDs |
| `MISSION_MANAGER` | `core/core/missions.py` | Background mission queue, scheduling, intervals |
| `NOTIFICATION_MANAGER` | `core/core/notifications.py` | Discord bot, Telegram/registered channel broadcast |
| `WORKSPACE_MANAGER` | `core/core/workspace.py` | Mission-scoped file storage paths |
| `ANALYSIS_MANAGER` | `core/emmuOEC/manager.py` | Campaigns, campaign findings, workspace files, exploit records, messages/log |
| `ANALYSIS_PIPELINE` | `core/emmuOEC/pipeline.py` | Campaign lifecycle: start, pause, resume, relaunch |
| `CTF_MANAGER` | `core/ctf/manager.py` | CTF events, challenge lifecycle, solver state, swarm findings, flag submission controls |
| `ACHIEVEMENT_MANAGER` | `core/emmu/achievements.py` | Achievement wall entries |
| `WRITEUP_MANAGER` | `core/emmu/writeups.py` | Published writeup/blog posts |

---

## Tool Count by Subsystem (tools.py)

| Subsystem | Tools |
|-----------|-------|
| Knowledge / Workspace | search_skills_knowledge, init_mission_workspace, record_achievement, record_writeup |
| Notifications | notify_user, notify_discord |
| Web Bug Bounty | get_active_targets, start_target_scan, get_target_details, add_target_finding, add_target_subdomain, add_target_endpoint, add_target_secret, update_target_status |
| Mobile Bug Bounty | get_mobile_targets, start_mobile_scan, save_mobile_target_finding, get_mobile_lab_status, start_mobile_lab, stop_mobile_lab, mobile_adb_command, mobile_app_action, mobile_frida_command, mobile_collect_artifact, get_mobile_patterns, add_mobile_pattern |
| Platform Intel | get_hackerone_programs, get_hackerone_program_details, get_latest_bug_bounty_report, get_intigriti_programs, get_intigriti_program_details, get_intigriti_program_scope |
| Bug Bounty Reporting | generate_report, stage_report, list_reports, get_report_detail, update_report, delete_report, submit_report_to_platform |
| Missions | schedule_background_mission, get_active_missions |
| emmuOEC | list_emmuoec_campaigns, create_emmuoec_campaign, get_emmuoec_campaign_details, add_emmuoec_repo_artifact, start/pause/resume/relaunch/delete_emmuoec_campaign, update_emmuoec_campaign_settings, get_emmuoec_campaign_logs, get_emmuoec_workspace_context, get_emmuoec_campaign_tasks, get/update/delete_emmuoec_finding, list/read_emmuoec_workspace_files, save/run_emmuoec_finding_exploit, append_emmuoec_campaign_note |
| CTF | list_ctf_events, get_ctf_event_details, get_ctf_event_runtime, get_ctf_challenge_logs, get_ctf_challenge_snapshot, get_ctf_solver_playbook, get_ctf_solver_playbook_by_category, solve_ctf_challenge, start/stop_ctf_event_autosolve, run_ctf_solver_command, verify_flag, get_swarm_findings, broadcast_finding, delete_ctf_event |

**Total: ~53 tools**

---

## Important Storage Rules

### Mobile findings (two separate buckets — never mix)
```
mobile_findings              ← automated scanner/recon output (read-only by AI)
mobile_vulnerabilities       ← save_mobile_target_finding() AI outputs ONLY
  (stored as plugin_data["ai_mobile_findings"])
mobile_ai_runtime            ← runtime/VNC/status state for the AI AGENT tab
mobile_ai_events             ← operator-facing mobile AI event timeline mirrored into logs
```

### emmuOEC workflow_mode values
```
standard             ← single agent, sequential
collaborative_swarm  ← multi-agent parallel
single_bridge        ← specific bridge only
emmuaterasu          ← full autonomous mode
```

### Env vars needed for platform tools
```
HACKERONE_USERNAME   ← required for get_latest_bug_bounty_report
HACKERONE_API_KEY    ← required for get_latest_bug_bounty_report
Discord bot token    ← required for notify_discord
```

### Report pipeline artifacts
```
workspace/reports/*.json   ← report lifecycle state (draft/staged/submitted/failed)
workspace/targets/<id>/... ← evidence artifacts referenced by vulnerability_information
```

---

## UI Entry Points

| Page | Template | Route owner |
|------|----------|-------------|
| Web targets list | `templates/ui/targets.html` | `core/ui.py` |
| Web target detail | `templates/ui/target_dashboard.html` | `core/ui.py` |
| Mobile targets list | `templates/ui/mobile.html` | `core/ui.py` |
| Mobile target detail | `templates/ui/target_dashboard_mobile.html` | `core/ui.py` |
| Main routes + API | `core/ui.py` | Flask app |

---

## MCP Exposure Path

```
core/emmu/tools.py
  ↓ @function_tool decorator
scripts/mcp_emmu_server.py
  ↓ FastMCP proxy + schema generation
MCP clients (Claude, Gemini CLI, etc.)
```

If a tool exists in tools.py but is missing from MCP → inspect the proxy wrapper first.
