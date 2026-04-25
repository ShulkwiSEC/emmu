# Mobile Bug Bounty

## Core model

The mobile subsystem is an Android-focused staged analysis engine centered on APK handling and source inspection.

Main file:

- `core/bugbounty/mobile/pipeline.py`

## Phase model

The pipeline builds phases dynamically:

- Preparation
  - `download`
  - `decompile`
- Security Audit
  - categories loaded from `core/bugbounty/mobile/patterns.py`

## Workflow

```mermaid
flowchart TD
    A[APK or package selected] --> B[Download if needed]
    B --> C[Decompile]
    C --> D[Static scan across enabled categories]
    D --> E[Persist mobile findings]
    E --> F[Review in target dashboard]
```

## Key behaviors

- The mobile pipeline runs on its own event loop thread.
- Findings are deduplicated by data type, value, file path, and line number.
- If source already exists in the workspace, the pipeline can fast-relaunch without repeating extraction.
- Categories are driven by the `CATEGORIES` mapping, so new detection areas can appear without rewriting the phase list.

## Data handling model

The repo-specific rule of thumb is:

- scanner output and recon-like buckets belong in mobile finding collections
- curated AI vulnerability records should stay distinct from raw scanner output

That keeps automated extraction separate from operator-reviewed vulnerability reporting.

## Workspace model

Mobile target data is still stored under the main target workspace layout:

```text
workspace/targets/<target_id>/
```

Uploaded APKs are resolved from:

```text
workspace/uploads/<target_id>.apk
```

## UI controls

The mobile UI supports:

- mobile target list
- launch and relaunch flows
- findings review
- file browsing
- per-step execution

## Best use case

Use this mode when the operator needs repeatable APK assessment with persistent storage and UI-assisted review, not just one-shot JADX output.
