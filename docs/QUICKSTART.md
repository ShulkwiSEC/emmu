# emmu Quick Start

Deploy `emmu` in minutes. Ensure you have Python 3.11+ and pip installed. WSL2 is highly recommended if you plan to use Linux-based security specialists or docker-backed analysis workflows.

### Installation

Install the core dependencies:

```bash
pip install -r requirements.txt
```

### Configuration

Create your local configuration from the provided examples:

```bash
cp .env.example .env
cp mcp.example.json mcp.json
```

Add at least one active model provider key in `.env`, then update `mcp.json` if you use MCP-backed tools.

### Launch

Start emmu in its new default interactive CLI mode with:

```bash
python run.py
```

Other launch modes:

```bash
python run.py --prompt "hello" # one-shot CLI prompt
python run.py --server         # API server only
python run.py --web            # API server + Web UI + emmuOEC
```

Inside the interactive CLI, you can launch the web stack without leaving chat:

```text
/web start
/web status
/web stop
```

When you use `--web`, this starts:

- the main web management UI on `http://localhost:5000`
- the emmu API/orchestrator service on port `8765`
- the emmuOEC campaign surface at `http://localhost:5000/emmuOEC`

### Interaction

The bridge API listens on port `8765`. Connect your Telegram bot or custom integration to the `/event` endpoint when you want conversational mission routing.

### emmuOEC

Use emmuOEC when you want campaign-based white-box analysis for repositories or uploaded artifacts.

emmuOEC adds:

- campaign launch and tracking
- workflow-loop execution
- planner-generated todos
- reviewer-gated findings
- runtime visibility
- workspace browsing and persisted reports

Read the full feature guide here: [`docs/EMMU_OEC.md`](EMMU_OEC.md)

---

**Tip**: Use `http://localhost:5000` for the web dashboards and `http://localhost:5000/emmuOEC` specifically for the emmuOEC campaign workflow.
