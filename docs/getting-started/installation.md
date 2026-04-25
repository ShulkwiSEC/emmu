# Installation

## Recommended prerequisites

- Python `3.11+`
- Git
- A working shell environment
- WSL2 if you want Linux-native recon tooling on Windows
- Docker if you want containerized execution or sandbox support

## Local installation

```bash
git clone https://github.com/ShulkwiSEC/emmu.git
cd emmu
pip install -r requirements.txt
pip install -e ./cai
```

## Optional skill and agent sync

The README shows the intended pattern for copying custom skills and agents into local LLM tooling directories:

```bash
cp skills/* ~/.gemini/skills/
cp skills/* ~/.codex/skills/
cp skills/* ~/.claude/skills/

cp agents/* ~/.gemini/agents/
cp agents/* ~/.codex/agents/
```

Adjust those targets to match your local providers and operating system.

## Docker-backed installation

Docker is the cleanest path when you want reproducibility, local model helpers, or sandbox-backed tooling:

```bash
docker compose -f docker-compose.model.yml up -d
docker compose up --build -d
```

## What the install gives you

| Component | Why it exists |
| --- | --- |
| `run.py` | Main launcher for CLI, server, and web modes |
| `cai/` | Local CAI framework dependency used for in-process agents |
| `core/` | Main application logic |
| `templates/` and `static/` | Web UI and public assets |
| `docs/` and `mkdocs.yml` | Material-for-MkDocs documentation source |

## Windows note

The README also includes a Windows/WSL registry tweak intended to keep Linux services available when Windows locks:

```bash
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LxssManager" /v "AutoStartService" /t REG_DWORD /d 1 /f
```

Only use that if it matches your workstation policy.

## After installation

Continue with:

1. [Configuration](configuration.md)
2. [Running emmu](running-emmu.md)
