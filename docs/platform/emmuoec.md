# emmuOEC

## What emmuOEC is

`emmuOEC` is emmu's campaign system for open-source and executable analysis.
It is built for white-box review, mixed artifact intake, iterative investigation loops, and evidence-driven findings.

Main files:

- `core/emmuOEC/manager.py`
- `core/emmuOEC/pipeline.py`

## Campaign model

Each campaign has:

- a unique workspace
- artifact records
- findings
- logs
- messages
- task state
- settings and allowed agents

The manager defines the product expansion as `emmu Open-source and Executable Campaigns`.

## Supported artifact types

The manager detects and handles:

- repositories
- APKs
- binaries
- archives
- scripts
- generic files

## Pipeline phases

`AnalysisPipeline` defines these major phases:

1. Intake
2. Classification
3. Static Triage
4. Specialist Analysis
5. Deep Analysis
6. Runtime Analysis
7. Consolidation

```mermaid
flowchart LR
    A[Intake] --> B[Classification]
    B --> C[Static Triage]
    C --> D[Specialist Analysis]
    D --> E[Deep Analysis]
    E --> F[Runtime Analysis]
    F --> G[Consolidation]
    G --> H[Reports, findings, tasks, notes]
```

## Investigation loop

emmuOEC is intentionally iterative, not single-pass.

```mermaid
flowchart TD
    A[Plan tasks] --> B[Investigate]
    B --> C[Review files]
    C --> D[Save findings]
    D --> E[Runtime validate]
    E --> F[Refine notes and memory]
    F --> A
```

## Workspace layout

The manager creates these folders for every campaign:

- `artifacts/`
- `repo/`
- `expanded/`
- `runtime/`
- `scratch/`
- `reports/`
- `findings/`

## Finding lifecycle

emmuOEC findings are first-class records, not loose text blobs.
The platform can:

- add findings
- update findings
- delete findings
## Bug Bounty Reporting

Campaign findings can be promoted to external bug bounty platforms (HackerOne, Intigriti) using the integrated reporting tools.

- `generate_report(...)` with `source_type="oec"` and `finding_id`
- Reports are stored in the global `workspace/reports/` for unified tracking
- Human-gate required for final submission

## Why emmuOEC is different

Compared with the bug bounty target pipeline, emmuOEC is:

- campaign-centric instead of target-centric
- artifact-aware instead of domain-first
- loop-driven instead of mostly linear
- report and exploit oriented at the finding level

## Best use case

Use emmuOEC when the operator wants a structured assessment of source repositories, archives, scripts, APKs, or binaries with persistent campaign memory and reproducible findings.
