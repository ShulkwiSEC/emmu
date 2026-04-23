# EMMU Operator Patterns

## Pattern: Web Bug Bounty Review

1. Pull current target state with `get_target_details(target_id)`.
2. Use Kali WSL for active work:
   `kali run <command>`
3. Persist confirmed issues with `add_target_finding(...)`.
4. Send operator updates with `notify_discord(...)`.

## Pattern: Mobile Review

1. Pull target state with `get_target_details(target_id)`.
2. Treat scanner recon and AI vulnerabilities separately.
3. Save confirmed vulnerabilities with `save_mobile_target_finding(...)`.
4. Include markdown, file, and line whenever possible.

## Pattern: Prompt Writing for EMMU Agents

- Tell the agent which EMMU tools to use.
- State the target ID explicitly.
- Distinguish recon from confirmed vulnerabilities.
- Tell the agent when to notify Discord.
- If live testing is expected, explicitly require `kali run <command>`.

## Pattern: Source-Code IDE Debugging

- File-open failures often come from:
  - non-relative paths
  - editor initialization race
  - missing URL fragment parsing
- Prefer target-relative paths and GitHub-style `#Lx-Ly` fragments.

## Pattern: MCP Debugging

- Registration failures with `KeyError: <param>` usually mean the wrapper lost parameter annotations.
- If only no-arg tools register, inspect the proxy wrapper first.

## Pattern: Safe State Changes

- Prefer manager/tool entry points over direct DB edits.
- Avoid breaking target versioning or plugin-backed fields.
- Preserve separation between UI presentation fields and stored canonical state.
