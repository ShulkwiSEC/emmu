# Installation & Deployment

Deploying Emmu is straightforward. Because Emmu integrates with deep native cybersecurity tools (e.g., Nmap, Subfinder, Ghidra) and complex AI dependencies, **Docker is the strictly recommended deployment method**.

> [!TIP]
> Emmu operates seamlessly inside WSL2 on Windows. If deploying locally without Docker, Kali Linux or an Ubuntu-based WSL2 environment is highly recommended.

---

## 1. Prerequisites

Before installing Emmu, ensure your environment meets the following requirements:
- **Git** (for cloning the repository).
- **Docker & Docker Compose** (for isolated, reproducible deployments).
- **Python 3.11+** (if deploying locally without Docker).

---

## 2. Docker Deployment (Recommended)

Docker isolates Emmu from your host system while automatically provisioning all necessary penetration testing tools, MCP integrations, and local LLM runners.

### Step 1: Clone the Repository
```bash
git clone https://github.com/ShulkwiSEC/emmu.git
cd emmu
```

### Step 2: Provision Local Models (Optional)
If you intend to use local models (e.g., via LM Studio or Ollama), you can spin up the model service:
```bash
docker compose -f docker-compose.model.yml up -d
```

### Step 3: Build and Start Emmu
To build the Emmu framework and start all associated services (including the Web Dashboard):
```bash
docker compose up --build -d
```

> [!NOTE]
> Once the containers are running, the Web Management UI will be accessible at `http://localhost:5000`.

---

## 3. Local Deployment (Advanced/CLI Only)

If you prefer to run Emmu directly on your host (e.g., within Kali Linux), you must manually manage your Python environment and binary dependencies.

### Step 1: Install Python Dependencies
```bash
git clone https://github.com/ShulkwiSEC/emmu.git
cd emmu
pip install -r requirements.txt

# Install the internal CAI SDK engine
pip install -e ./cai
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
