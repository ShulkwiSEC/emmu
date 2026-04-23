---
name: emmu-pro
description: Use when working inside the EMMU repository or operating EMMU agents, scanners, targets, campaigns, dashboards, MCP tools, missions, notifications, or Kali-assisted bug bounty workflows. This skill provides the repo-specific operating model, tool routing rules, storage rules, and file map needed to work correctly in EMMU.
---

# EMMU Pro

Use this skill for any task that is primarily about operating, extending, debugging, or guiding EMMU itself.

## Use This Skill When

- The task is inside the `emmu` repo.
- The user wants changes to EMMU agents, tools, prompts, dashboards, or pipelines.
- The task involves web bug bounty targets, mobile pentest targets, `emmuOEC`, CTF automation, missions, or notifications.
- The task involves MCP registration, tool exposure, or agent prompt/tool awareness.

## Core Operating Rules

1. Identify the subsystem first.
   Web bug bounty, mobile bug bounty, `emmuOEC`, CTF, MCP/server, UI, or mission/notification plumbing.

2. Use the right persistence path.
   Web findings go through `add_target_finding(...)`.
   Mobile AI vulnerability findings go through `save_mobile_target_finding(...)`.
   Do not mix mobile scanner recon data with AI vulnerability data.

3. Use the right target view.
   Web targets use `get_active_targets()` and `get_target_details(target_id)`.
   Mobile targets use `get_mobile_targets()` and `get_target_details(target_id)`.

4. Prefer official EMMU tools over ad hoc file edits to stored state.
   Update target, finding, mission, and campaign state through the tool layer or manager layer, not by editing database-backed files directly.

5. For live bug bounty operations, prefer Kali WSL tooling.
   Use `kali run <command>` for active recon, fuzzing, crawling, exploitation checks, and verification.
   Use EMMU tools for persistence, orchestration, and notifications.

6. Notify intentionally.
   Use `notify_discord(...)` for confirmed vulnerabilities, high-signal leads, and major milestones.
   Fall back to `notify_user(...)` if Discord is unavailable.

7. Treat MCP exposure as a schema problem first.
   If tools fail to register, inspect the wrapper in `scripts/mcp_emmu_server.py` before blaming the tool bodies.

## Fast Routing

### Web Bug Bounty

- Read `references/emmu-tools.md` for the web tool set.
- Main files:
  - `core/bugbounty/web/scanner/`
  - `core/bugbounty/targets.py`
  - `templates/ui/target_dashboard.html`
  - `templates/ui/targets.html`

### Mobile Bug Bounty

- Main files:
  - `core/bugbounty/mobile/`
  - `core/bugbounty/targets.py`
  - `templates/ui/target_dashboard_mobile.html`
  - `templates/ui/mobile.html`
- Important rule:
  - `mobile_findings` = scanner/recon buckets
  - `mobile_vulnerabilities` = AI-added vulnerability findings only

### emmuOEC

- Main files:
  - `core/emmuOEC/manager.py`
  - `core/emmuOEC/pipeline.py`
  - `core/emmu/tools.py`
- Use campaign tools and workspace APIs instead of guessing campaign structure.

### CTF

- Main files:
  - `core/ctf/manager.py`
  - `core/ctf/prompt_engine.py`
  - `core/emmu/tools.py`
- Be careful with `verify_flag(...)` and shared solver state.

### MCP / Tool Exposure

- Main files:
  - `scripts/mcp_emmu_server.py`
  - `core/emmu/tools.py`
- If registration fails, inspect proxy signatures, annotations, and schema generation.

### UI / Dashboard

- Main files:
  - `core/ui.py`
  - `templates/ui/`
- If source-code IDE navigation is involved, check URL fragment handling and target-relative file paths.

## References

- Read [references/repo-map.md](references/repo-map.md) for the subsystem map and main files.
- Read [references/emmu-tools.md](references/emmu-tools.md) when changing tool behavior, prompts, or agent workflows.
- Read [references/operator-patterns.md](references/operator-patterns.md) for practical patterns and failure modes.
