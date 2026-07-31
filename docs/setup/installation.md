# Installation & Deployment

Deploying Emmu is straightforward. Because Emmu integrates with deep native cybersecurity tools (e.g., Nmap, Subfinder, Ghidra) and complex AI dependencies, **Docker is the strictly recommended deployment method**. The whole point of the Docker setup is that the only thing you need on the host is Docker + `make` — no per-machine Go/Playwright/security-tool installs.

---

## 1. Prerequisites

Before installing Emmu, ensure your environment meets the following requirements:
- **Git** (for cloning the repository).
- **Docker & Docker Compose** (for isolated, reproducible deployments).
- **[uv](https://docs.astral.sh/uv/)** and **Python 3.11+** (only if deploying locally without Docker).

---

## 2. Docker Deployment (Recommended)

Docker isolates Emmu from your host system while automatically provisioning all necessary penetration testing tools and MCP integrations.

### Step 1: Clone the repository and bootstrap local config
```bash
git clone https://github.com/ShulkwiSEC/emmu.git
cd emmu
make setup
```
`make setup` copies `.env.example` → `.env` and `mcp.json.example` → `mcp.json` if they don't already exist (it never overwrites existing files). Edit `.env` and set at least `EMMU_UI_PASSWORD` — there is no built-in default, and the web UI refuses to start without it.

### Step 2: Build and start Emmu
```bash
make up
```
This is enough for cloud-LLM users (OpenRouter, Groq, OpenAI, Gemini, etc. configured in `.env`).

If you want a local model instead, use:
```bash
make up-local-llm
```
This additionally starts an `ollama` service and pulls `phi3:mini` on first run.

If you use the CTF Manager's sandbox feature (`core/ctf/manager.py`), it spins up sibling Docker containers, which requires giving the app container access to the host's Docker socket:
```bash
make up-ctf-sandbox
```
See `docker-compose.ctf-sandbox.yml` for the security tradeoff (root-equivalent host access) before enabling this.

> [!NOTE]
> Once the containers are running, the Web Management UI will be accessible at `http://localhost:5000`.

Other useful targets: `make logs`, `make shell`, `make down`, `make test`. Run `make build-ctf-sandbox` once if you want the CTF sandbox image (`emmu-ctf-sandbox`) built locally.

> [!NOTE]
> The vendored `cai/` framework (Alias Robotics' Cybersecurity AI engine) has its own separate `cai/dockerized/` and `cai/.devcontainer/` assets. Those belong to `cai`'s own upstream development workflow, not Emmu's deployment — you don't need them to run Emmu.

---

## 3. Local Deployment (Advanced/CLI Only)

If you prefer to run Emmu directly on your host (e.g., within Kali Linux), you must manually manage your Python environment and binary dependencies. Emmu uses [uv](https://docs.astral.sh/uv/) as its dependency manager (a single lockfile pins both Emmu's and the vendored `cai` framework's dependencies together).

### Step 1: Install dependencies
```bash
git clone https://github.com/ShulkwiSEC/emmu.git
cd emmu
uv sync
```

### Step 2: Install MCP Servers and Custom Skills
Emmu requires its custom skills and agents to be copied into your local AI configuration directories (such as `~/.claude/` or `~/.gemini/`).

```bash
# Copy Skills
cp -r skills/emmu-pro/claude/* ~/.claude/skills/emmu-pro/
cp -r skills/emmu-pro/codex/* ~/.codex/skills/emmu-pro/
cp -r skills/emmu-pro/gemini-cli/* ~/.gemini/skills/emmu-pro/

# Copy Agents
cp -r agents/emmu-pro/claude/* ~/.claude/agents/emmu-pro/
cp -r agents/emmu-pro/codex/* ~/.codex/agents/emmu-pro/
cp -r agents/emmu-pro/gemini-cli/* ~/.gemini/agents/emmu-pro/
```

> [!WARNING]
> If you are running Emmu locally inside Windows WSL, you may encounter timeouts when the system sleeps. To keep the LxssManager alive, run the following in an elevated Windows command prompt:
> `reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LxssManager" /v "AutoStartService" /t REG_DWORD /d 1 /f`

---

## Next Steps

Once the platform is installed, proceed to the [Environment & Configuration](configuration.md) guide to connect Emmu to your preferred AI models (Groq, OpenRouter, Gemini) and MCP servers.
