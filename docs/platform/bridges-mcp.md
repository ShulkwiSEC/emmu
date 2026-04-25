# Agents, Bridges, and MCP

## Internal agents

Internal agents are created by `core/emmu/agents/factory.py`.
They are CAI-backed agents with tool access and provider-specific model config.

Current metadata-backed agent families include:

- `groq-agent`
- `openrouter-agent`
- `lmstudio-agent`
- custom local profiles loaded from config

## What internal agents can do

The agent factory wires tool access for:

- skill search
- notifications
- mission workspace creation
- target management
- mobile target support
- bug bounty platform lookup
- CTF control and verification
- emmuOEC campaign operations

That gives internal agents bridge-like parity for many tasks.

## External bridges

Bridge instances are managed by `core/core/bridges/manager.py`.
The default registry loads:

- Gemini CLI bridge
- Codex bridge
- Claude Code bridge

Bridges can be enabled, disabled, and reloaded when config changes.

## Bridge selection behavior

Bridge execution order is influenced by:

- enabled status
- `EMMU_MASTER_BRIDGE`
- explicit allowlists from CLI or runtime flows

The orchestrator can:

- prefer bridges first
- prefer internal agents first
- restrict execution to named agents or bridges

## MCP loading

`EMMU_MANAGER` loads configured MCP servers in the background using `mcp.json`.

Important behaviors:

- empty config is handled gracefully
- stdio and SSE transports are both supported
- loading uses bounded concurrency
- each server is verified by calling `list_tools()`

## Why MCP matters

MCP turns emmu from a prompt router into a real execution layer.
It lets agents operate against live tools instead of pretending actions were completed.

## Local profiles and bridge overrides

The Settings page gives operators two important escape hatches:

1. Add local in-process agents backed by LM Studio, Ollama, or any OpenAI-compatible endpoint.
2. Repoint Codex or Claude bridges at custom gateways.

This makes emmu flexible even when one provider is rate limited or unavailable.

## Recommended operating model

- Use internal agents when you want fast tool-aware execution with local control.
- Use bridges when you want external model quality or a specific bridge workflow.
- Use MCP for deterministic tool execution whenever possible.
