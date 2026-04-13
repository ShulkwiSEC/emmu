# emmuOEC

`emmuOEC` is emmu's campaign-oriented white-box analysis surface for repositories, archives, scripts, APKs, binaries, and mixed artifact bundles. It gives operators a dedicated launcher, a per-campaign dashboard, persistent workspaces, reviewer-gated findings, and a loop-driven specialist workflow that can continue investigating without collapsing into a single-pass scan.

## Initial Release Scope

This is the published release of emmuOEC. The current feature set is centered on:

- campaign creation for repository URLs and uploaded artifacts
- source-aware classification and static triage
- specialist review with bridge-aware routing
- optional docker-backed runtime validation
- reviewer-approved findings and persistent reports
- campaign chat, logs, entities, settings, and runtime visibility
- workflow loops and planner-generated todos

## Access

Start emmu with the web surface enabled:

```bash
python run.py --web
```

For terminal-first usage, `python run.py` now starts the default interactive CLI chat, while emmuOEC itself remains available through `--web`.

If you are already inside the interactive CLI, you can launch the web surface without leaving the session:

```text
/web start
```

Then open:

```text
http://localhost:5000/emmuOEC
```

The main emmuOEC page is the campaign launcher and campaign list. Each campaign row opens a dedicated target dashboard.

## Main Dashboard

The emmuOEC main dashboard is designed for operators who need to launch and monitor multiple analysis runs.

It currently provides:

- campaign creation with repository and file intake
- workflow mode selection
- workflow loop limit selection
- allowed agent and allowed bridge selection
- operator notes and instructions
- runtime policy controls
- searchable and filterable campaign list
- horizontal campaign rows with status, progress, summary, stats, and actions

## Target Dashboard

Each campaign gets its own operations dashboard with the following panes:

- `Overview`: campaign KPIs, summary, triage buckets, recent findings, intake snapshot, and loop tracker
- `Explorer`: read-only workspace browser with Monaco file viewing
- `Findings`: consolidated reviewer-approved findings only
- `Artifacts`: attached repository and file inventory
- `Runtime`: runtime events and runtime policy visibility
- `Chat`: campaign-scoped chat with Markdown, KaTeX, and Mermaid/UML rendering
- `Workflow`: live task flow, phase tracking, memory counts, and workflow summary
- `Todos`: planner-generated tasks for the ongoing campaign
- `Logs`: detailed campaign execution output
- `Entities`: allowed execution agents and available backends
- `Settings`: workflow mode, workflow loop max, runtime policy, Discord routing, operator notes, and authorized entities

## Workflow Pipeline

emmuOEC campaigns move through a fixed high-level pipeline:

1. `Intake`
2. `Classification`
3. `Static Triage`
4. `Specialist Analysis`
5. `Runtime Analysis`
6. `Consolidation`

The specialist phase is where the new loop engine and todo planner become most important.

## Workflow Loop

The workflow loop exists so a campaign can keep working instead of stopping after a single specialist pass.

Loop rules:

- if `workflow_loop_max` is omitted, the default is `10`
- if `workflow_loop_max` is `0`, the loop is unbounded
- if `workflow_loop_max` is a positive integer, the loop stops after that many passes

Loop flow:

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

### What each stage does

- `receive`: ingest current campaign context, findings, memory, todo state, and operator guidance
- `investigate`: run the current specialist pass against prioritized evidence
- `source code review`: focus on code paths and file-level evidence from the workspace
- `memorize / evaluations`: write memory items and preserve intermediate judgments
- `save new findings`: persist newly-supported findings before the next pass
- `memorize`: snapshot state again after finding consolidation
- `next loop`: move into the following pass or exit when the configured loop limit is reached

## Planner Todos

emmuOEC now generates explicit planner todos for the campaign. These tasks are surfaced in the `Todos` tab so both the AI system and the operator can see what is being attempted.

Todo planning is useful because it:

- exposes the current investigation plan
- makes loop progression easier to audit
- gives operators a way to understand what the AI intends to do next
- preserves campaign-level execution context instead of hiding it in prompts only

## Findings Model

The findings pane is intentionally reviewer-gated.

- static triage can create preliminary evidence-backed entries
- specialist analysis can propose additional findings
- reviewer consolidation keeps only supported output
- the final `Findings` tab is meant to show consolidated findings, not raw speculation

## Runtime and Reports

When runtime is enabled and the artifact type is supported, emmuOEC can run runtime validation inside the configured docker sandbox.

Generated campaign outputs are written into the workspace, including:

- summary report
- findings report
- workflow report
- memory report
- task flow report
- runtime logs when runtime is used

## Campaign Chat

The campaign chat is not just a plain textbox. It is designed as an operator console for steering a specific campaign.

Current chat capabilities:

- campaign-scoped message history
- Markdown rendering
- KaTeX math rendering
- Mermaid and UML-style diagram rendering
- operator follow-up during and after campaign execution

## Workflow Modes

The current UI exposes these workflow mode options:

- `standard`
- `collaborative_swarm`
- `single_bridge`
- `emmuaterasu`

These settings control campaign coordination behavior and are preserved as part of campaign configuration.

## Demo Videos

- Main dashboard overview: https://github.com/user-attachments/assets/589bb9e8-bfac-4f32-93b2-b2339f17d655
- Target dashboard walkthrough: https://github.com/user-attachments/assets/6c2a7d9a-f943-4212-9fc1-73e7cd6b0e40

## Summary

emmuOEC is the operator-facing release for persistent, campaign-based white-box review inside emmu. Its establishes the full dashboard surface, configurable workflow loops, todo planning, evidence preservation, runtime visibility, and reviewer-approved reporting as core platform capabilities.
