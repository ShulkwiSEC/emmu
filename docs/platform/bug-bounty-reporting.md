# Bug Bounty Reporting

EMMU provides a structured, human-gated vulnerability reporting pipeline that integrates with **HackerOne** and **Intigriti** bug bounty platforms. Reports follow a strict lifecycle: **Draft → Staged → Submitted**, ensuring the operator maintains full control over what gets sent to external platforms.

---

## Architecture Overview

```
┌───────────────────────────────────────────────┐
│            AI Agent / Scanner                 │
│  generate_report() → stage_report()           │
└──────────────┬────────────────────────────────┘
               │ Draft / Staged
               ▼
┌───────────────────────────────────────────────┐
│           REPORT_STORE                        │
│  File-backed persistence (workspace/reports/) │
│  Lifecycle: draft → staged → submitted/failed │
└──────────────┬────────────────────────────────┘
               │ Operator confirms
               ▼
┌───────────────────────────────────────────────┐
│        Platform API Clients                   │
│  HackerOneClient.create_report()              │
│  Intigriti: Local export (no submission API)  │
└───────────────────────────────────────────────┘
```

## Report Lifecycle

| Status    | Description                                          |
|-----------|------------------------------------------------------|
| `draft`   | Report created, editable, not yet validated.         |
| `staged`  | Validated and ready for operator review.             |
| `submitted`| Sent to the platform (or marked for manual submit). |
| `failed`  | Submission attempt failed; can be retried.           |

## Human Gate (Security)

**The AI agent is explicitly prohibited from submitting reports autonomously.**

- The `submit_report_to_platform` tool requires `confirm_send=True`
- This flag **must** be set by the operator, never by the agent
- The dashboard UI requires explicit click-through confirmation via a modal dialog
- API submission requires `{"confirm": true}` in the request body

## Agent Tools

All tools are registered as `@function_tool` in `core/emmu/tools.py`:

| Tool                        | Purpose                                      |
|-----------------------------|----------------------------------------------|
| `generate_report()`        | Create a draft report from scan findings     |
| `stage_report()`           | Validate and promote draft → staged          |
| `list_reports()`           | List reports with status/platform filters    |
| `get_report_detail()`      | View full report content                     |
| `update_report()`          | Edit draft/staged report fields              |
| `delete_report()`          | Delete draft/staged reports                  |
| `submit_report_to_platform()`| Submit staged report (human-gated)         |

### Example Workflow

```python
# Agent creates a draft
generate_report(
    title="Reflected XSS on /search",
    platform="hackerone",
    program_handle="example-corp",
    vulnerability_information="## Summary\n\nReflected XSS via the `q` parameter...",
    severity_rating="high",
    impact="Attacker can steal session cookies.",
    source_type="web",
    source_target_id="target-uuid",
)

# Agent validates and stages
stage_report("RPT-1714568400-abc123")

# Operator reviews in dashboard, clicks "AUTHORIZE SUBMISSION"
# Or via API: submit_report_to_platform("RPT-...", confirm_send=True)
```

## Dashboard UI

The main dashboard (`/dashboard`) includes:

- **Report Statistics**: Total, draft, staged, submitted counts
- **Latest Reports Table**: Shows recent reports with severity/platform badges
- **Action Buttons**: View detail (modal), Delete, Submit (with confirmation)

### Target Dashboard Integration

Each finding card in the web target dashboard includes a **📝 Report** button that:
1. Prompts for platform (hackerone/intigriti) and program handle
2. Creates a pre-filled draft report via `POST /api/reports`
3. The report appears on the main dashboard for review

## API Endpoints

| Method   | Endpoint                          | Description                         |
|----------|-----------------------------------|-------------------------------------|
| `GET`    | `/api/reports`                    | List reports with filters           |
| `POST`   | `/api/reports`                    | Create a new draft report           |
| `GET`    | `/api/reports/<id>`               | Get full report detail              |
| `PUT`    | `/api/reports/<id>`               | Update report fields                |
| `DELETE` | `/api/reports/<id>`               | Delete a draft/staged report        |
| `POST`   | `/api/reports/<id>/submit`        | Submit to platform (requires confirm)|

### Query Parameters (GET /api/reports)

- `status`: draft, staged, submitted, failed
- `platform`: hackerone, intigriti
- `source_type`: web, mobile, oec
- `target_id`: Filter by EMMU target ID
- `limit`: Max results (default 50, max 200)

## Platform-Specific Behavior

### HackerOne

- Reports are submitted via `POST /hackers/reports` using JSONAPI format
- Requires `HACKERONE_API_KEY` and `HACKERONE_USERNAME` in Config
- Returns platform report ID and URL on success

### Intigriti

- **No researcher-side submission API exists**
- Reports are staged locally and marked as "manual" submission
- The system generates formatted Markdown for copy/paste into the Intigriti portal
- The `get_submissions()` method provides read-only tracking (requires company token)

## Storage

Reports are stored as individual JSON files in `workspace/reports/`:

```
workspace/reports/
├── RPT-1714568400-abc123.json
├── RPT-1714568401-def456.json
└── ...
```

Each file contains the complete report data including metadata, vulnerability description, impact, submission status, and platform response details.

## Configuration

| Config Key             | Purpose                        |
|------------------------|--------------------------------|
| `HACKERONE_API_KEY`    | HackerOne API authentication   |
| `HACKERONE_USERNAME`   | HackerOne API username         |
| `INTIGRITI_API_TOKEN`  | Intigriti API access token     |
