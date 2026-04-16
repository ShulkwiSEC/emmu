# emmu Agent Factory Prompt Composition

Source: [core/emmu/agents/factory.py](c:/Users/shulkwi/Desktop/Work/emmu/core/emmu/agents/factory.py)

## Base in-process agent prompt

```text
instructions = Config.CAI_INSTRUCTIONS
```

`Config.CAI_INSTRUCTIONS` is built from the main persona or the `CAI_INSTRUCTIONS` environment override, then the runtime tool-awareness suffix is appended so new core tool families remain visible to agents.

## Cyber agent specialization suffixes

`create_cyber_agent("recon")`

```text
Focus on target discovery, subdomain enumeration, and service fingerprinting.
```

`create_cyber_agent("exploit")`

```text
Focus on vulnerability validation, payload generation, and exploit development.
```

## Specialist prompt pattern

```text
{Config.CAI_INSTRUCTIONS}

SPECIALIST FOCUS: {description_from_SpecialistRegistry}
```

## Bridge parity note appended to in-process agents

```text
[BRIDGE PARITY] This agent runs as an in-process bridge. You have access to CTF, verification, and notification tools. When solving CTF challenges: first consult `get_ctf_challenge_logs` and `get_ctf_event_details` for context, when you write or patch exploit.py / solve.py, use `run_ctf_solver_command(challenge_id, command)` to run it and inspect the real output, then use `verify_flag(challenge_id, flag)` to check flag correctness. If a flag is correct, use `broadcast_finding(task_id, agent_id, finding)` or `notify_user` to notify operators. Prefer calling tools rather than asserting actions in plain text.
```

## Current emmuOEC campaign-control tool family

These tools are now part of the in-process agent tool list and are also reflected in the runtime prompt suffix:

- `list_emmuoec_campaigns`
- `get_emmuoec_campaign_details`
- `create_emmuoec_campaign`
- `add_emmuoec_repo_artifact`
- `start_emmuoec_campaign`
- `pause_emmuoec_campaign`
- `resume_emmuoec_campaign`
- `relaunch_emmuoec_campaign`
- `delete_emmuoec_campaign`
- `update_emmuoec_campaign_settings`
- `get_emmuoec_campaign_logs`
- `get_emmuoec_workspace_context`
- `get_emmuoec_campaign_tasks`
- `get_emmuoec_finding_details`
- `update_emmuoec_finding`
- `delete_emmuoec_finding`
- `list_emmuoec_workspace_files`
- `read_emmuoec_workspace_file`
- `save_emmuoec_finding_exploit`
- `run_emmuoec_finding_exploit`
- `append_emmuoec_campaign_note`
