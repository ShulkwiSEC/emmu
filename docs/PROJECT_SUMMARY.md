# emmu: Project Summary

`emmu` (Enhanced MCP Utilities) is a private, mission-driven automation bridge for cybersecurity work. It combines specialist routing, persistent workspaces, bridge integrations, and operator-facing dashboards so technical investigations can move from intake to validated output without collapsing into a single chat exchange.

### Autonomous Parallelism

The platform is built around concurrent mission handling. Technical workloads are offloaded from the main interaction layer so specialists can continue working while the bridge remains responsive for steering, logging, and review.

### Interactive CLI

`python run.py` now starts a default interactive CLI chat. The terminal surface supports slash commands for runtime inspection, local plan/todo tracking, target management, and launching the web stack directly from the same session with `/web start`.

### Expert Specialization

emmu routes tasks to domain experts across web exploitation, binaries, mobile analysis, OSINT, infrastructure review, and adjacent workflows. Reviewer loops and evidence preservation are used to reduce unsupported output and keep technical results auditable.

### emmuOEC

The release of **emmuOEC** adds a campaign-based white-box analysis surface to emmu. It introduces:

- campaign launch and campaign dashboards
- source-aware and executable-aware intake
- workflow-loop execution with configurable max passes
- planner-generated todos
- reviewer-gated findings
- runtime visibility and persisted workspace reports

See [`docs/EMMU_OEC.md`](EMMU_OEC.md) for the dedicated feature guide.

### Automated Dissemination

Validated outcomes can be preserved as reports, findings exports, runtime logs, and structured campaign artifacts. emmu also retains its broader dissemination story through writeups, dashboards, and platform integrations.

---

**emmu** now spans both autonomous mission routing and persistent campaign-oriented white-box analysis through emmuOEC.
