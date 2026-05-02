# emmu Documentation

<div class="hero-grid">
  <div class="hero-panel">
    <div class="eyebrow">Autonomous Cyber AI Platform</div>
    <h1>emmu is a security operations control plane for AI-driven bug bounty, white-box review, and CTF automation.</h1>
    <p class="soft">
      This documentation replaces the older loose markdown set with a single MkDocs + Material site.
      It covers product positioning, setup, architecture, workflows, UI management, agents, bridges,
      emmuOEC, bug bounty operations, CTF workflows, media, and founder context.
    </p>
    <p>
      emmu combines a local-first operator experience with orchestrated AI agents, external bridges,
      MCP tools, persistent workspaces, and a web dashboard that can manage targets, campaigns,
      missions, writeups, integrations, and runtime activity.
    </p>
  </div>
  <div class="hero-panel">
    <div class="eyebrow">Identity</div>
    <p><strong>Name:</strong> emmu</p>
    <p><strong>Expansion:</strong> Enhanced MCP Utilities</p>
    <p><strong>Modes:</strong> Bug bounty, mobile analysis, emmuOEC, CTF, missions, and AI operations</p>
    <p><strong>Interfaces:</strong> CLI, API server, Web UI, Discord, Telegram, writeups, and public docs</p>
    <p><strong>Founder:</strong> <span class="founder-chip">@shulkwisec</span></p>
  </div>
</div>

<div class="metric-strip">
  <div class="metric-card">
    <div class="metric-value">4</div>
    <div class="metric-label">Primary operating surfaces</div>
  </div>
  <div class="metric-card">
    <div class="metric-value">3</div>
    <div class="metric-label">Major execution families</div>
  </div>
  <div class="metric-card">
    <div class="metric-value">5+</div>
    <div class="metric-label">Management domains</div>
  </div>
  <div class="metric-card">
    <div class="metric-value">1</div>
    <div class="metric-label">Unified documentation site</div>
  </div>
</div>

## What emmu covers

- Web bug bounty target onboarding, recon, analysis, findings, exports, and workspace control.
- Mobile APK-oriented analysis with decompile-first flows, reusable source workspaces, structured findings, and an opt-in autonomous runtime lab with redroid or physical-device execution plus live dashboard preview.
- emmuOEC campaign-oriented white-box and executable assessment with loops, runtime validation, and exploit/report lifecycle support.
- Bug bounty reporting platform with autonomous report generation (draft), staging for review, and platform-specific submission (HackerOne/Intigriti) with human-gate controls.
- CTF event orchestration with solver workflows, bridge collaboration, leaderboard tracking, flag verification, and Discord logging.
- Agent management, MCP server exposure, bridge backend overrides, local LLM profiles, environment editing, logs, and integrations.

## System view

```mermaid
flowchart TD
    operator[Operator]
    ui[Web UI]
    cli[CLI]
    api[FastAPI Bridge]
    orchestrator[Orchestrator]
    agents[Internal Agents]
    bridges[External Bridges]
    mcps[MCP Servers]
    targets[Bug Bounty Targets]
    oec[emmuOEC Campaigns]
    ctf[CTF Events]
    workspaces[Workspace and DB]

    operator --> ui
    operator --> cli
    ui --> orchestrator
    cli --> orchestrator
    api --> orchestrator
    orchestrator --> agents
    orchestrator --> bridges
    agents --> mcps
    bridges --> mcps
    orchestrator --> targets
    orchestrator --> oec
    orchestrator --> ctf
    targets --> workspaces
    oec --> workspaces
    ctf --> workspaces
```

## Documentation map

<div class="card-grid">
  <div class="doc-card">
    <h3>Product</h3>
    <p>Positioning, business model framing, feature coverage, branding, founder context, and demo media.</p>
  </div>
  <div class="doc-card">
    <h3>Getting Started</h3>
    <p>Install, configure, launch, and deploy emmu in local, web, and Docker-backed modes.</p>
  </div>
  <div class="doc-card">
    <h3>Platform</h3>
    <p>Architecture, agents, bridges, MCP, web bug bounty, mobile workflows, emmuOEC, CTF, and management UI.</p>
  </div>
  <div class="doc-card">
    <h3>Operations</h3>
    <p>Workspace layout, security posture, persistence, integrations, and extensibility guidance.</p>
  </div>
</div>

## Quick start

```bash
git clone https://github.com/ShulkwiSEC/emmu.git
cd emmu
pip install -r requirements.txt
pip install -e ./cai
cp .env.example .env
python run.py --web
```

Key runtime endpoints after launch:

- `http://localhost:5000/` for the public landing page
- `http://localhost:5000/login` for the protected operator UI
- `http://localhost:5000/docs/` for this public documentation site
- `http://localhost:8765/` for the API server default port when `--web` is used

## Core code landmarks

| Area | Primary files |
| --- | --- |
| Launch and mode selection | `run.py`, `core/app.py`, `core/ui.py` |
| Config and persistence | `core/core/config.py`, `core/core/database.py` |
| Orchestration and routing | `core/core/orchestrator.py`, `core/core/router.py`, `core/core/manager.py` |
| Web bug bounty | `core/bugbounty/targets.py`, `core/bugbounty/web/scanner/pipeline.py` |
| Mobile bug bounty | `core/bugbounty/mobile/pipeline.py`, `core/bugbounty/mobile/ai_workflow.py`, `core/bugbounty/mobile/lab_runtime.py` |
| emmuOEC | `core/emmuOEC/manager.py`, `core/emmuOEC/pipeline.py` |
| CTF | `core/ctf/manager.py`, `core/ctf/prompt_engine.py`, `core/ctf/playbooks.py` |
| Agent and bridge layer | `core/emmu/agents/factory.py`, `core/core/bridges/manager.py` |

## Public brand assets

<div class="media-grid">
  <div class="media-card">
    <h3>Primary Logo</h3>
    <img class="image-frame" src="/static/images/logo.png" alt="emmu logo">
  </div>
  <div class="media-card">
    <h3>Platform Preview</h3>
    <video class="video-frame" controls preload="metadata">
      <source src="/static/videos/emmu.mp4" type="video/mp4">
    </video>
  </div>
</div>

## Read this next

1. Start with [Positioning and Business Model](product/positioning.md) if you need the product story and business framing.
2. Move to [Installation](getting-started/installation.md), [Configuration](getting-started/configuration.md), and [Running emmu](getting-started/running-emmu.md) for setup.
3. Use the platform section for subsystem-specific operational detail: bug bounty, mobile, emmuOEC, CTF, and management.
