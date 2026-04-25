# Workflows, UI, and Management

## Web UI role

The Flask UI in `core/ui.py` is the main operator control panel for emmu.
It is not a thin shell. It owns much of the platform's management surface.

## Public routes

| Route | Purpose |
| --- | --- |
| `/` | Public landing page |
| `/writeups` | Public writeup list |
| `/writeup/<id>` | Public writeup detail |
| `/feedback` | Public feedback page |
| `/docs/` | Public documentation site |

## Protected management areas

| Route area | What it manages |
| --- | --- |
| `/dashboard` | Cross-platform status view |
| `/targets` | Web bug bounty targets |
| `/mobile` | Mobile targets |
| `/emmuOEC` and `/oec` | emmuOEC campaign management |
| `/ctf` | CTF events and challenge operations |
| `/agents` | Specialist registry |
| `/mcp` | MCP server config and visibility |
| `/missions` | Scheduled mission control |
| `/settings` | Integrations, agents, bridges, local profiles, and environment |
| `/logs` | Runtime log access |
| `/chat` | Chamber interface |

## Dashboard model

The dashboard is intentionally operations-focused:

- top emmuOEC files by severity and count
- top issue clusters
- total targets
- active scans
- solved CTF challenges
- active solvers
- findings count
- inventory, resources, and live log panes

## Settings surface

The settings page is one of emmu's most important differentiators because it turns configuration into an operator workflow.

It manages:

- active integrations
- agent enable or disable state
- bridge backend overrides
- custom local LLM profiles
- direct `.env` editing

## Missions and writeups

emmu also includes supporting workflow layers:

- Missions for scheduled background work
- Writeups for public or internal reporting output
- Templates for reusable prompt or workflow snippets

## Why this matters

The UI makes emmu usable as a daily operating system for AI-assisted security work rather than a collection of disconnected scripts.
