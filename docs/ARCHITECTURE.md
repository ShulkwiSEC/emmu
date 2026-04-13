# emmu Architecture

The `emmu` bridge is a Python orchestration layer built around FastAPI, long-running managers, and operator-facing dashboards. It connects messaging and UI surfaces to specialist reasoning backends, bridge integrations, persistent workspaces, and campaign state.

### Lifecycle Management

`EmmuManager` governs startup, backend discovery, bridge registration, and shared execution services. It initializes reasoning agents, refreshes available backends, and exposes the core operational state used by the web interfaces.

### Interactive CLI Surface

The default operator entrypoint is now the interactive CLI launched by `python run.py`. It maintains local session history, plan items, todo items, routing state, and background web-runtime state. The CLI can also spawn and manage the web stack from inside the same session through `/web start`, `/web status`, and `/web stop`, instead of forcing the operator to leave the active terminal conversation.

### Specialist Routing

The specialist router classifies tasks and forwards them to the best available internal agent or external bridge. This is the main routing path for chat-style mission work and also feeds campaign review workflows that need specialist analysis.

### Mission Execution

Technical workloads are handled asynchronously so the platform can continue serving UI requests and operator steering while analysis runs in the background. Reviewer loops, findings consolidation, and artifact-localized workspaces are all part of that execution path.

### emmuOEC Campaign Layer

The emmuOEC release adds a campaign-oriented analysis layer on top of the main emmu stack.

At a high level, emmuOEC provides:

- campaign creation for repository URLs and uploaded artifacts
- source-aware classification and triage
- specialist analysis with bridge-aware execution
- configurable workflow loops
- planner-generated todos
- runtime validation
- findings, memory, logs, and reports persisted per workspace

Workflow loop model:

```mermaid
flowchart LR
    A[receive] --> B[investigate]
    B --> C[source code review]
    C --> D[memorize / evaluations]
    D --> E[save new findings]
    E --> F[memorize]
    F --> G[next loop]
    G --> A
```

### Technical Dissemination

Results are exposed through dashboards, structured reports, findings exports, runtime logs, and workspace artifacts. This keeps emmu usable both as a live operator console and as a persistent evidence system.

## Data Flow

1. Request or campaign intake enters the platform.
2. Files and repositories are localized into a workspace.
3. Routing selects the relevant specialist or bridge.
4. Analysis produces evidence, tasks, memory, and candidate findings.
5. Reviewer logic consolidates supported output.
6. Reports, logs, and workspace state are persisted for operator review.

## Directory Structure

```text
/
|-- run.py          # Server entry point
|-- core/           # Logic, managers, routers, bridges, and OEC pipeline
|-- agents/         # Specialist library and factory
|-- utils/          # Shared file and environment helpers
|-- templates/      # Web UI templates
|-- workspace/      # Dynamic campaign and mission workspaces
`-- docs/           # Documentation
```
