# Web Bug Bounty

## Core model

The web bug bounty subsystem is built around:

- target records in `TargetManager`
- a staged `ReconPipeline`
- persistent findings and workspace data
- operator controls exposed in `core/ui.py`

## Pipeline phases

`core/bugbounty/web/scanner/pipeline.py` defines three major phases:

1. Passive Recon
2. Active Discovery
3. Endpoint Recon and Analysis

```mermaid
flowchart LR
    A[Target added] --> B[Passive recon]
    B --> C[Subdomain queue]
    C --> D[Active discovery]
    D --> E[Endpoint queue]
    E --> F[Deep analysis]
    F --> G[Findings and workspace]
```

## Important behaviors

- Subdomain and endpoint queues deduplicate work.
- Concurrency caps are explicitly used to avoid tool storms.
- Shodan queries are batched across active scans.
- Targets can be paused, resumed, relaunched, or stopped.
- Individual steps can be manually run or skipped.

## What is persisted per target

Target records can hold:

- subdomains
- endpoints
- parameters
- ports
- cloud resources
- technologies
- secrets
- screenshots
- plugin data
- findings
- logs

## Workspace model

Target workspaces live under:

```text
workspace/targets/<target_id>/
```

The UI helper ensures subfolders for:

- `ai/`
- `reports/`
- `notes/`
- `terminal/`

## Operator UI surface

The web UI exposes:

- target list
- target detail page
- findings CRUD
- workspace browser
- file editor
- terminal controls
- export API

## Suggestions and platform integrations

The bug bounty subsystem also exposes a suggestions API for bug bounty program sources, tied to platform integrations and operator filters.

## Best use case

Use this mode when the operator wants a persistent target-centric workflow rather than an ad hoc recon run.

## Vulnerability Reporting

Findings from web targets can be converted into structured bug bounty reports:

1. Click **📝 Report** on any finding card in the target dashboard
2. Select the target platform (HackerOne / Intigriti) and program handle
3. A draft report is created and visible on the main dashboard
4. Stage the report for review, then submit with operator confirmation

For full details, see [Bug Bounty Reporting](bug-bounty-reporting.md).

### Key Features
- Human-gated submission — AI agents cannot submit autonomously
- Full lifecycle tracking (Draft → Staged → Submitted)
- HackerOne API integration for automated submission
- Intigriti local staging with Markdown export for manual submission

