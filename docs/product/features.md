# Feature Overview

## High-level capability map

| Domain | What emmu does | Main files |
| --- | --- | --- |
| Web bug bounty | Manages targets, recon phases, findings, workspace files, scripts, exports, and terminal access | `core/bugbounty/targets.py`, `core/bugbounty/web/scanner/pipeline.py`, `core/ui.py` |
| Mobile bug bounty | Handles APK-oriented workflows, decompile/source reuse, category-based audits, and structured findings | `core/bugbounty/mobile/pipeline.py`, `core/bugbounty/mobile/steps/` |
| emmuOEC | Runs campaign-based source and executable analysis with artifact intake, loops, runtime checks, and finding lifecycle management | `core/emmuOEC/manager.py`, `core/emmuOEC/pipeline.py` |
| CTF Manager | Tracks events, refreshes challenges, launches solvers, verifies flags, and mirrors runtime into Discord | `core/ctf/manager.py`, `core/ctf/prompt_engine.py` |
| Agents and bridges | Uses internal agents plus bridge connectors such as Codex and Claude, with config-driven fallback ordering | `core/emmu/agents/factory.py`, `core/core/bridges/manager.py` |
| MCP | Connects and exposes configured MCP servers so tools can be used inside emmu | `core/core/manager.py`, `mcp.json` |
| UI and ops | Provides dashboard, settings, logs, templates, missions, writeups, integrations, and public landing surfaces | `core/ui.py`, `templates/ui/` |

## Feature groups

<div class="card-grid">
  <div class="doc-card">
    <h3>Operator interfaces</h3>
    <p>Interactive CLI, API server, Web UI, writeups, public docs, and chat chamber.</p>
  </div>
  <div class="doc-card">
    <h3>Execution backends</h3>
    <p>Internal CAI-based agents, external bridges, MCP servers, and local agent profiles.</p>
  </div>
  <div class="doc-card">
    <h3>Persistence</h3>
    <p>Workspace folders, logs, SQLAlchemy database state, artifacts, and reports.</p>
  </div>
  <div class="doc-card">
    <h3>Management</h3>
    <p>Settings, environment editing, bridge overrides, local profiles, integrations, missions, and logs.</p>
  </div>
</div>

## Public-to-private flow

```mermaid
flowchart LR
    A[Public landing page] --> B[Writeups]
    A --> C[Public docs]
    A --> D[Login]
    D --> E[Dashboard]
    E --> F[Targets]
    E --> G[Mobile]
    E --> H[emmuOEC]
    E --> I[CTF]
    E --> J[Settings]
```

## Feature detail by mode

### Web bug bounty

- Add or relaunch web targets.
- Run passive, active, and deep analysis phases.
- Pause, resume, skip, or manually trigger steps.
- Persist findings, endpoints, secrets, ports, technologies, plugin data, and screenshots.
- Inspect and edit workspace files from the UI.
- Open a target-bound terminal session.

### Mobile bug bounty

- Upload APKs or reuse previously extracted source code.
- Run preparation plus category-driven static audit steps.
- Persist mobile findings in dynamic buckets.
- Keep scanner data separate from curated vulnerability entries.
- Optionally hand off to an autonomous post-static AI workflow with a target-scoped Docker lab.
- Stream the emulator in the mobile dashboard through a dedicated `AI AGENT` tab with runtime status and event timeline.
- Expose mobile runtime tools for ADB, app actions, Frida, lab lifecycle control, and artifact capture.

### emmuOEC

- Create campaigns and attach repositories or uploaded artifacts.
- Run intake, classification, triage, specialist review, deep analysis, runtime analysis, and consolidation.
- Generate task lists, logs, reports, exploits, and campaign notes.
- Manage findings as first-class records with deeper sections and PoC execution support.

### CTF Manager

- Add events from CTFd or rCTF.
- Select solver workflow: collaborative swarm, single bridge, or emmuaterasu.
- Refresh challenge lists and launch autosolve loops.
- Verify candidate flags and keep challenge logs.
- Track leaderboard position for the configured team name.

### Management surface

- Start and stop Discord and Telegram integrations.
- Toggle agents without deleting keys.
- Override Codex and Claude bridge backends.
- Configure local LLM agent profiles.
- Edit `.env` values from the UI.

## README parity

The documentation site intentionally absorbs the old README-only knowledge:

- Product overview and brand framing
- Video showcase and media references
- Quick start and Docker guidance
- emmuOEC release notes
- CTF demonstrations
- Founder attribution

That keeps the README useful while moving the durable detail into a browsable documentation system.
