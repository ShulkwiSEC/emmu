# emmu Bridge Protocol Prompt

Sources:

- [core/core/bridges/codex.py](c:/Users/shulkwi/Desktop/Work/emmu/core/core/bridges/codex.py)
- [core/core/bridges/gemini.py](c:/Users/shulkwi/Desktop/Work/emmu/core/core/bridges/gemini.py)
- [core/core/bridges/claude.py](c:/Users/shulkwi/Desktop/Work/emmu/core/core/bridges/claude.py)

Bridge adapters prepend the base emmu persona and then append this wrapper before the task body:

```text
{Config.CAI_INSTRUCTIONS}

AGENT-TO-AGENT BRIDGE PROTOCOL:
1. Treat this prompt as a direct communication from another agent (emmu).
2. Use MCP tools for environment interaction.
3. Provide technical, high-signal responses.

MODE: {SPECIALIST_KEY_UPPER_IF_PRESENT}

{compressed_or_saved_history_if_present}

Task: {prompt}
```

Notes:

- The `MODE:` line is only added when the orchestrator routed the task to a specialist key such as `rce`.
- All three bridge implementations use this same structure.
