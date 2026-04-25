# Architecture

## Architectural shape

emmu is organized as a local-first orchestration system with multiple operator entry points and multiple execution backends.

```mermaid
flowchart TD
    cli[CLI]
    web[Flask Web UI]
    api[FastAPI Bridge API]
    cfg[Config and Environment]
    orch[Orchestrator]
    router[Specialist Router]
    mgr[EMMU Manager]
    agents[In-process Agents]
    bridges[Bridge Manager]
    mcp[MCP Servers]
    bb[Bug Bounty Pipelines]
    oec[emmuOEC Pipeline]
    ctf[CTF Manager]
    db[SQLAlchemy DB]
    ws[Workspace]

    cli --> orch
    web --> bb
    web --> oec
    web --> ctf
    web --> mgr
    api --> orch
    cfg --> orch
    cfg --> mgr
    orch --> router
    orch --> agents
    orch --> bridges
    mgr --> mcp
    agents --> mcp
    bb --> db
    bb --> ws
    oec --> db
    oec --> ws
    ctf --> db
    ctf --> ws
```

## Major layers

### Launch layer

- `run.py` selects CLI, API, or web mode.
- `core/app.py` hosts the API layer.
- `core/ui.py` hosts the Flask operator UI and now the public docs route.

### Configuration layer

- `core/core/config.py` resolves environment variables, paths, local profiles, and bridge overrides.
- Configuration is partly file-backed and partly UI-managed.

### Orchestration layer

- `core/core/orchestrator.py` decides whether to execute through bridges or in-process agents.
- `core/core/router.py` picks specialist focus.
- `core/core/manager.py` loads MCP servers and refreshes agent state.

### Execution layer

- Internal agents are created by `core/emmu/agents/factory.py`.
- External bridge connectors are managed by `core/core/bridges/manager.py`.
- MCP tools are connected in the background and exposed to agents.

### Domain engines

- Web bug bounty: `core/bugbounty/`
- Mobile bug bounty: `core/bugbounty/mobile/`
- emmuOEC: `core/emmuOEC/`
- CTF: `core/ctf/`

## Persistence model

emmu is not stateless. The design depends on persistent operational context:

- SQLAlchemy-backed records in the main database
- Workspace folders under `workspace/`
- Long-running logs in `emmu_logs/`
- Campaign, target, and challenge-specific artifacts

## Why the architecture matters

This architecture gives emmu four practical advantages:

1. It can serve multiple operator surfaces without duplicating logic.
2. It can switch between internal and external AI execution backends.
3. It can preserve evidence and runtime context instead of treating every prompt as isolated.
4. It can host specialized subsystems without collapsing them into one giant generic agent.
