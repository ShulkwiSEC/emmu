# EMMU Tooling Guide

## Bug Bounty Tools

### Web

- `get_active_targets()`
  - Summary of active web targets.
- `get_target_details(target_id)`
  - Canonical target state for both web and mobile.
- `start_target_scan(domain, force_restart=False)`
  - Create/reset and start a web target scan.
- `add_target_finding(target_id, severity, name, description)`
  - Primary persistence path for confirmed web findings.
- `add_target_subdomain(...)`
- `add_target_endpoint(...)`
- `add_target_secret(...)`
- `update_target_status(...)`

### Mobile

- `get_mobile_targets()`
  - Summary of active Android/mobile targets.
- `start_mobile_scan(package_name, apk_url="", apk_path="", force_restart=False)`
  - Create/reset and start a mobile scan.
- `save_mobile_target_finding(...)`
  - Primary persistence path for AI mobile vulnerabilities.
  - Supports markdown, file, line, severity, status, and stable `finding_id`.
- `get_mobile_patterns()`
- `add_mobile_pattern(...)`

## Notification Tools

- `notify_discord(message, channel_id="", thread_id="", thread_name="", create_thread=False, severity="info")`
- `notify_user(message, severity="info")`

Use them when:
- a confirmed vulnerability is found
- a high-signal lead is worth operator attention
- a long-running review hits a major milestone

## Platform Intelligence

- `get_hackerone_programs()`
- `get_hackerone_program_details(handle)`
- `get_latest_bug_bounty_report(program_name, platform="hackerone")`
- `get_intigriti_programs()`
- `get_intigriti_program_details(program_id)`
- `get_intigriti_program_scope(program_id, version_id)`

Important:
- `get_latest_bug_bounty_report(...)` now prefers the official HackerOne Hacker API Hacktivity endpoint.
- It depends on valid `HACKERONE_USERNAME` and `HACKERONE_API_KEY`.

## emmuOEC Tools

Use the campaign/finding/workspace tools in `core/emmu/tools.py` when working on:
- campaign creation and launch
- campaign details/logs/tasks
- finding updates/deletes
- workspace listing and reads
- exploit execution and saved exploit artifacts

When changing emmuOEC behavior, inspect:
- `core/emmuOEC/manager.py`
- `core/emmuOEC/pipeline.py`

## CTF Tools

Use the CTF tool family for:
- listing events
- viewing challenge state
- launching/stopping solvers
- running solver commands
- verifying flags
- recording or reading swarm findings

Be careful with:
- duplicate submissions
- challenge ownership/race conditions
- event runtime state

## MCP Exposure Rule

If a tool exists in `core/emmu/tools.py` but does not appear through MCP:

1. Inspect `scripts/mcp_emmu_server.py`.
2. Check wrapped proxy `__signature__`.
3. Check wrapped proxy `__annotations__`.
4. Check Pydantic/FastMCP schema generation.
5. Only then suspect the tool body.
