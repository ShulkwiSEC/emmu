# EMMU Repo Map

## Core Topology

- `core/bugbounty/`
  - Web scanner, mobile scanner, target storage, and recon/finding state.
- `core/emmu/`
  - Agent-facing tools, achievements, writeups, knowledge helpers.
- `core/emmuOEC/`
  - White-box analysis campaigns, findings, workspace management, exploit workflow.
- `core/ctf/`
  - CTF events, challenge lifecycle, solver orchestration, flag submission.
- `core/core/`
  - Config, DB, notifications, missions, bridge/router plumbing, app manager.
- `core/ui.py`
  - Flask routes and UI API endpoints.
- `templates/ui/`
  - Dashboards and front-end logic.
- `scripts/mcp_emmu_server.py`
  - FastMCP wrapper over `core.emmu.tools`.

## Main State Owners

- `TARGET_MANAGER`
  - `core/bugbounty/targets.py`
  - Owns web/mobile targets, counts, findings, logs, secrets, endpoints, and plugin-backed mobile AI findings.

- `MISSION_MANAGER`
  - `core/core/missions.py`
  - Owns background missions and scheduling.

- `NOTIFICATION_MANAGER`
  - `core/core/notifications.py`
  - Owns Discord/user broadcast plumbing.

- `ANALYSIS_MANAGER` and `ANALYSIS_PIPELINE`
  - `core/emmuOEC/manager.py`
  - `core/emmuOEC/pipeline.py`
  - Own campaign storage, findings, workspace files, exploit records.

- `CTF_MANAGER`
  - `core/ctf/manager.py`
  - Owns CTF event/challenge runtime, solver state, swarm findings, and flag submission controls.

## UI Entry Points

- Web targets list: `templates/ui/targets.html`
- Mobile targets list: `templates/ui/mobile.html`
- Mobile target detail: `templates/ui/target_dashboard_mobile.html`
- Main app routes/API: `core/ui.py`

## Important Storage Rule

- Mobile scanner recon stays in `mobile_findings`.
- AI-confirmed mobile vulnerabilities stay in `plugin_data["ai_mobile_findings"]` and surface as `mobile_vulnerabilities`.
- Do not collapse these back into one bucket.
