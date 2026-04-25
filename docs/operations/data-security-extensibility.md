# Data, Security, and Extensibility

## Local-first data model

emmu keeps most state inside the local project structure.

Important roots:

- `workspace/`
- `data/`
- `emmu_logs/`
- `output/`
- `static/`

## Workspace breakdown

| Path | Purpose |
| --- | --- |
| `workspace/targets/` | Per-target bug bounty and mobile workspaces |
| `workspace/analysis/` | emmuOEC campaign workspaces |
| `workspace/ctf/` | CTF challenge and event state |
| `workspace/attachments/` | Uploaded assets |
| `workspace/uploads/` | Uploaded APK storage and similar intake files |

## Security posture

The codebase reflects a practical local-first security stance:

- UI authentication is required for operator surfaces outside the public routes.
- Sensitive execution is generally tied to workspace scope or configured tooling.
- Findings, logs, and artifacts remain local unless integrations are explicitly enabled.
- Notifications are opt-in through Discord, Telegram, or other external channels.

## Operational caution

Because emmu can run tools, shells, bridges, and sandbox workloads, the operator should still treat it like a powerful offensive security workstation:

- isolate credentials
- review bridge and MCP configuration carefully
- keep public exposure limited
- use dedicated environments for higher-risk testing

## Extending emmu

There are several clean extension points:

| Extension point | Where to work |
| --- | --- |
| New internal agent behavior | `core/emmu/agents/` |
| New bridge backend | `core/core/bridges/` |
| New MCP integrations | `mcp.json` plus server implementation |
| New bug bounty steps | `core/bugbounty/web/scanner/steps/` |
| New mobile analysis logic | `core/bugbounty/mobile/steps/` and `patterns.py` |
| New emmuOEC analysis capability | `core/emmuOEC/` |
| New UI pages | `templates/ui/` plus `core/ui.py` routes |

## Repo navigation cheat sheet

| Directory | Meaning |
| --- | --- |
| `core/` | Main application logic |
| `templates/` | HTML templates and prompt templates |
| `static/` | CSS, images, PWA assets, and public videos |
| `integrations/` | Discord, Telegram, and bug bounty platform adapters |
| `skills/` | Custom skill definitions |
| `agents/` | Agent prompts or profiles |
| `docs/` | Documentation source |

## Documentation maintenance

This MkDocs site should now be the source of truth for durable documentation.
Future updates should prefer:

1. adding or editing pages under `docs/`
2. rebuilding the site with `mkdocs build`
3. keeping the README concise and link-oriented
