# Mobile Bug Bounty

## Core model

The mobile subsystem is an Android-first staged analysis system with two layers:

- a deterministic static pipeline for APK acquisition, decompile, and category-based source review
- an opt-in autonomous runtime layer that starts after static scan completion and operates inside a target-scoped Docker lab

Primary modules:

- `core/bugbounty/mobile/pipeline.py`
- `core/bugbounty/mobile/ai_workflow.py`
- `core/bugbounty/mobile/lab_runtime.py`

## Phase model

The mobile pipeline builds phases dynamically:

- Preparation
  - `download`
  - `decompile`
- Security Audit
  - categories loaded from `core/bugbounty/mobile/patterns.py`
- AI Processing
  - starts only when `mobile_ai_enabled=true` on the target
  - launches the autonomous mobile workflow after static scan finishes

## Workflow

```mermaid
flowchart TD
    A[APK or package selected] --> B[Download if needed]
    B --> C[Decompile]
    C --> D[Static scan across enabled categories]
    D --> E[Persist mobile findings]
    E --> F{mobile_ai_enabled}
    F -- no --> G[Completed]
    F -- yes --> H[Start mobile AI workflow]
    H --> I[Launch runtime profile: redroid or physical ADB device]
    I --> J[Agent uses ADB Frida app actions and artifact capture]
    J --> K[Persist AI findings logs and reports]
```

## Autonomous mobile AI lab

The mobile AI layer is designed as a target-local lab, not a shared global runtime.

- The lab is started by `MobileAIWorkflowManager` after the static scan finishes.
- The runtime is owned by `MobileLabRuntimeManager`.
- The default lab profile is `redroid`.
- The default runtime base is `wsl2_linux`.
- The default display path is a dashboard live preview fed by ADB screenshots.

The runtime layer now supports multiple profiles:

- `redroid`
  - Android container runtime with host-side ADB connectivity
  - default profile for emulator-backed mobile AI execution
- `usb_device`
  - operator-selected physical Android phone connected through ADB
  - useful when emulator fidelity is not enough or the app depends on real hardware behavior
- `android-emulator-frida`
  - legacy docker-android path retained for compatibility

The runtime helpers cover:

- emulator startup
- physical device attach
- ADB execution
- app launch and interaction
- Frida server bootstrap
- screenshots and runtime artifact capture

## Tooling surface for agents

The mobile AI workflow extends `core/emmu/tools.py` with runtime tools:

- `get_mobile_lab_status(target_id)`
- `start_mobile_lab(target_id)`
- `stop_mobile_lab(target_id)`
- `mobile_adb_command(target_id, command, capture_output=True)`
- `mobile_app_action(target_id, action, value="", extra="")`
- `mobile_frida_command(target_id, action, script_path="", package_name="")`
- `mobile_collect_artifact(target_id, artifact_type)`

These tools are available to the EMMU agent factory so the mobile AI prompt can operate from source review into live runtime manipulation without leaving the target workspace.

The operator selects the runtime profile and optional target ADB serial from the mobile target creation flow.

## Data handling model

The repo-specific rule remains strict:

- `mobile_findings` stores scanner output and recon-like buckets
- `mobile_vulnerabilities` stores curated AI vulnerability entries created with `save_mobile_target_finding(...)`

Do not mix these two buckets.

The runtime layer also stores operator-facing telemetry:

- `mobile_ai_runtime`
- `mobile_ai_events`

These are exposed through target refresh payloads and mirrored into the existing target log stream.

## Bug Bounty Reporting

The mobile subsystem integrates with the EMMU reporting engine to allow agents and operators to generate platform-ready reports from confirmed findings.

- `generate_report(...)` with `source_type="mobile"`
- `stage_report(report_id)` to promote for review
- Reports are persisted separately in `workspace/reports/` to allow for cross-target reporting management.

## Workspace model

Mobile target data stays under the target workspace:

```text
workspace/targets/<target_id>/
```

The mobile AI layer adds target-local subfolders:

```text
workspace/targets/<target_id>/
  ai/
    prompt.md
    run_meta.json
    transcript.md
    final_reply.md
  reports/
    ai_summary.md
  lab/
    artifacts/
    logs/
    scripts/
```

Uploaded APKs are still resolved from:

```text
workspace/uploads/<target_id>.apk
```

## UI and monitoring

The mobile UI now exposes AI controls at two layers:

- `templates/ui/mobile.html`
  - target creation toggle for `AI AGENT`
  - runtime profile selection: `redroid`, `Physical Android device`, or legacy docker-android
  - optional ADB device selector for plugged-in phones
  - workflow mode selection
  - allowed agents and bridges
  - Discord channel fields
  - lab profile and overlay mode
- `templates/ui/target_dashboard_mobile.html`
  - new `AI AGENT` tab
  - embedded live view that uses noVNC when a runtime exposes it and ADB-backed preview otherwise
  - current action and active tool indicators
  - operator-facing event timeline
  - runtime state controls for start, stop, and restart

The existing Logs tab remains the canonical append-only audit trail. Mobile AI events are mirrored into that stream automatically.

## Key behaviors

- The static mobile pipeline and the autonomous AI workflow run independently but on the same target record.
- Findings are deduplicated by data type, value, file path, and line number.
- If source already exists in the workspace, the pipeline can fast-relaunch without repeating extraction.
- Categories are driven by the `CATEGORIES` mapping, so new detection areas can appear without rewriting the phase list.
- Operator-visible telemetry is summarized as actions and evidence notes, not raw chain-of-thought.

## Best use case

Use this mode when the operator needs repeatable APK assessment that begins with static analysis and can continue into a monitored runtime lab with persistent evidence, logs, and target-scoped artifacts.
