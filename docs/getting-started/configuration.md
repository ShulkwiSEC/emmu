# Configuration

## Primary config files

| File | Purpose |
| --- | --- |
| `.env` | Runtime configuration, credentials, ports, toggles, and model settings |
| `mcp.json` | MCP server definitions and transport settings |
| `data/bridge_backends.json` | Saved bridge override settings from the UI |
| `data/local_agent_profiles.json` | Saved custom local LLM profiles |

## Bootstrapping

```bash
cp .env.example .env
cp mcp.json.example mcp.json
```

If your repo still only contains `mcp.json.example` in another branch or local setup, use that example file as the starting point.

## Important environment variables

### Runtime and workspace

| Variable | Meaning |
| --- | --- |
| `LISTEN_PORT` | API port for the FastAPI server |
| `EMMU_UI_PASSWORD` | Password used by the protected web UI |
| `EMMU_MAIN_WORKSPACE` | Custom workspace root if you do not want the default `workspace/` |
| `EMMU_DB_PATH` | Override database path |

### Models and providers

The config loader supports multiple providers and uses a priority model:

1. Groq
2. OpenRouter
3. OpenAI-compatible direct config
4. Local agent profiles
5. LM Studio
6. Ollama

Representative variables:

- `GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_BASE_URL`
- `OPENROUTER_API_KEY`, `OPENROUTER_MODEL`, `OPENROUTER_BASE_URL`
- `OPENAI_API_KEY`, `OPENAI_MODEL`, `OPENAI_BASE_URL`
- `GEMINI_API_KEY`, `GEMINI_MODEL`, `GEMINI_BASE_URL`
- `LMSTUDIO_API_BASE`, `LMSTUDIO_MODEL`
- `OLLAMA_API_BASE`, `OLLAMA_MODEL`

### Platforms and notifications

- `DISCORD_BOT_TOKEN`
- `PUSHOVER_TOKEN`
- `PUSHOVER_USER`
- `HACKERONE_USERNAME`
- `HACKERONE_API_KEY`
- `INTIGRITI_API_TOKEN`
- `SHODAN_API_KEY`
- `NVD_API_KEY`

### emmu behavior

- `EMMU_MCP_CONCURRENCY`
- `EMMU_MASTER_BRIDGE`
- `DISABLED_AGENTS`
- `EMMU_CTF_SANDBOX_IMAGE`
- `EMMU_CTF_SANDBOX_FALLBACK_IMAGE`
- `EMMU_CTF_SANDBOX_AUTOBUILD`

## MCP configuration

`mcp.json` is loaded by `core/core/manager.py`. Each server can be:

- Stdio-backed with `command`, `args`, and `env`
- SSE-backed with `url`, headers, and timeouts
- Disabled with `"enabled": false`

emmu loads MCPs in the background so the core engine can come up before every tool is fully connected.

## UI-managed configuration

The Settings screen in the web UI lets operators update:

- Integration process state
- Agent enable/disable status
- Bridge backend overrides for Codex and Claude
- Local agent profiles
- Raw `.env` values

That means not every configuration change requires hand-editing files.

## Local agent profiles

Local profiles make in-process agents appear as first-class execution backends.
Each profile stores:

- name
- id
- service
- base URL
- model
- API key
- enabled status
- optional think-block stripping

## Bridge backend overrides

The UI also supports bridge mode switching:

- Codex bridge can be pointed at OpenAI-compatible endpoints
- Claude bridge can be pointed at Anthropic-compatible endpoints

That is useful for LM Studio, Ollama gateways, LiteLLM, and custom local relays.
