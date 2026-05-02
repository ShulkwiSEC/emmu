# EMMU Operator Patterns

---

## Pattern: Web Bug Bounty Review (Manual + Agentic)

```
1. get_active_targets()
   → find target_id and current phase

2. get_target_details(target_id)
   → review subdomains, endpoints, current findings

3. kali run "httpx -l subdomains.txt -sc -title -td"
   kali run "feroxbuster -u https://target.com -w /wordlist.txt"
   kali run "nuclei -u https://target.com -severity critical,high"

4. add_target_subdomain(target_id, "dev.example.com", is_live=True, source="manual")
   add_target_endpoint(target_id, "/api/v2/admin/users")

5. add_target_finding(target_id, "High", "IDOR on /api/orders", "...")
   → scope check is automatic; URLs in description are validated

6. notify_discord("🐛 High IDOR confirmed on target.com/api/orders", channel_id="...")
   update_target_status(target_id, "Manual Testing", "IDOR exploitation", 80)
```

---

## Pattern: Mobile Security Review

```
1. get_mobile_targets()
   → find target_id for the package

2. get_target_details(target_id)
   → review mobile_vulnerabilities (AI findings) vs mobile_recon_findings (scanner)

3. kali run "jadx -d output/ app.apk"
   kali run "grep -r 'API_KEY\|SECRET\|password' output/sources/"

4. save_mobile_target_finding(
     target_id=target_id,
     category="secrets",
     title="Hardcoded Firebase API key",
     markdown="## Finding\n\nFound in `BuildConfig.java:42`...",
     severity="High",
     status="CONFIRMED",
     file="sources/com/example/BuildConfig.java",
     line=42,
     finding_id="secrets:firebase-api-key"
   )

5. notify_discord("📱 High severity: hardcoded secret in com.example.app", ...)
```

**Rule:** Never use `add_target_finding()` for mobile AI vulnerabilities — always use `save_mobile_target_finding()`.

---

## Pattern: emmuOEC Campaign (Full Lifecycle)

```
1. create_emmuoec_campaign(
     name="Target Corp Audit",
     repo_url="https://github.com/target/app",
     workflow_mode="collaborative_swarm",
     operator_instructions="Focus on authentication and API security.",
     start=True
   )

2. get_emmuoec_campaign_details(campaign_id, include_logs=True, log_tail_lines=50)

3. get_emmuoec_campaign_tasks(campaign_id, include_todos_only=True)
   → see what the agent has planned

4. get_emmuoec_workspace_context(campaign_id)
   → synthesized codebase summary

5. get_emmuoec_finding_details(campaign_id, finding_id)
   update_emmuoec_finding(
     campaign_id, finding_id,
     writeup="## Impact\n...",
     poc="curl -X POST ...",
     impact="Full authentication bypass",
     recommendation="Validate JWT signature server-side"
   )

6. save_emmuoec_finding_exploit(campaign_id, finding_id, "exploit.py", content="...")
   run_emmuoec_finding_exploit(campaign_id, finding_id, timeout_s=60)

7. append_emmuoec_campaign_note(campaign_id, "Verified exploit against staging env.", role="user")
```

---

## Pattern: CTF Challenge Solve (Full)

```
1. list_ctf_events()
   get_ctf_event_details(event_id)

2. get_ctf_challenge_snapshot(challenge_id)
   → ALWAYS do this first: workspace health, files, hints, playbook

3. get_ctf_solver_playbook_by_category(category)
   → read the strategy before starting

4. solve_ctf_challenge(challenge_id)
   OR write solve.py, then:
   run_ctf_solver_command(challenge_id, "python3 solve.py", timeout_s=75)

5. If flag candidate appears:
   verify_flag(challenge_id, "flag{candidate}", agent_id="solver")

6. On correct:
   record_achievement("Solved", "Challenge Name", "Got RCE via buffer overflow")
   broadcast_finding(event_id, "solver", "FLAG: flag{...}")
   notify_user("🚩 Flag captured: Challenge Name | flag{...}", severity="error")
```

---

## Pattern: Background Mission (Recurring Recon)

```
schedule_background_mission(
  prompt="""
    Target: target.com (target_id: abc123)
    1. Run: kali run "subfinder -d target.com -silent"
    2. For each new subdomain found, call add_target_subdomain(target_id, subdomain, is_live=False, source="subfinder")
    3. Probe with: kali run "httpx -l subdomains.txt -sc"
    4. Mark live ones with add_target_subdomain(target_id, subdomain, is_live=True, source="httpx")
    5. If any new subdomains are found, call notify_discord with a summary.
  """,
  delay_minutes=0,
  interval_hours=24
)
```

---

## Pattern: New Platform Program Recon

```
1. get_intigriti_programs()
   → find program by name, extract program['id'] (GUID)

2. get_intigriti_program_details(program_id)
   → extract version_id from response

3. get_intigriti_program_scope(program_id, version_id)
   → get all in-scope domains

4. For each in-scope domain:
   start_target_scan(domain)

5. get_latest_bug_bounty_report(program_name, platform="hackerone")
   → learn what similar vulns have been found recently
```

---

## Pattern: Bug Bounty Report Submission (Confirmed Finding → Platform)

```
# After confirming a vulnerability with evidence and PoC:

1. generate_report(
     title="Reflected XSS via q parameter on /search",
     platform="hackerone",
     program_handle="target-corp",
     vulnerability_information="""
## Summary
Reflected XSS on the /search endpoint via the `q` parameter.

## Steps to Reproduce
1. Navigate to `https://target.com/search?q=<script>alert(1)</script>`
2. Observe script execution in the browser console.

## Impact
Attacker can steal session cookies and hijack user accounts.

## PoC
See `poc.py` in the workspace.
     """,
     severity_rating="high",
     impact="Session hijacking, cookie theft, full account takeover",
     source_type="web",             # or "mobile" / "oec"
     source_target_id="abc123",     # EMMU target ID
     finding_id="finding-xyz"       # optional EMMU finding ID
   )
   → returns report_id (e.g. "RPT-XXXXXXXXXXXX")

2. stage_report(report_id)
   → validates fields and promotes to STAGED

3. notify_discord(
     "📝 Bug bounty report staged for review: Reflected XSS on /search (HIGH) — target-corp",
     channel_id="...",
     severity="info"
   )

4. STOP — do NOT call submit_report_to_platform()
   → Operator reviews in dashboard Reports tab
   → Operator calls submit_report_to_platform(report_id, confirm_send=True)
```

**Key rules:**
- Agent generates and stages reports but NEVER submits
- `vulnerability_information` must be Markdown with Summary, Steps, Impact, PoC
- Set `source_type` to match the subsystem (web/mobile/oec)
- Link to workspace exploit files for supporting evidence

**Mandatory completion rules:**
- Confirmation is incomplete unless report is generated + staged + operator notified.
- Include `Evidence` and `Artifacts` sections in `vulnerability_information`.
- If command injection/command execution exists, include a terminal screenshot path showing command + output.

**Recommended `vulnerability_information` skeleton:**
```markdown
## Summary
...

## Preconditions
...

## Steps to Reproduce
1. ...

## PoC
~~~http
...
~~~

## Evidence
- [Trigger screenshot](workspace/.../screenshots/trigger.png) - shows exploit trigger input
- [Result screenshot](workspace/.../screenshots/result.png) - shows vulnerable behavior
- [Terminal screenshot](workspace/.../screenshots/terminal_cmdi.png) - shows exploit command + output

## Artifacts
- `workspace/.../poc.py`
- `workspace/.../request_response.txt`

## Impact
...

## Mitigation
...
```

---

## Pattern: Report Management (List, Edit, Delete)

```
1. list_reports(status="draft", platform="hackerone", source_type="web")
   → review existing reports and their states

2. get_report_detail(report_id)
   → read full report content

3. update_report(report_id, vulnerability_information="...", impact="...")
   → patch specific fields (only draft/staged)

4. delete_report(report_id)
   → remove unwanted draft/staged reports
```

---

## Pattern: MCP Tool Debugging

```
Symptom: Tool not appearing in MCP
  1. grep scripts/mcp_emmu_server.py for the tool name
  2. Check if proxy preserves __signature__ and __annotations__
  3. Check for Optional[List[str]] params — wrap as Optional[str] if needed
  4. Restart MCP server after any fix

Symptom: "KeyError: <param>" on registration
  → wrapper lost parameter annotations
  → inspect how the proxy is built, ensure get_annotations() is called

Symptom: Only no-arg tools register
  → proxy wrapper issue — all tools with params fail schema gen
  → inspect FastMCP version and Pydantic model_fields generation
```

---

## Pattern: Prompt Writing for EMMU Agents

Good agent prompts MUST include:

```
- Target ID or campaign ID explicitly
- Which EMMU tools to use at each step
- When to use kali run vs EMMU tools
- When to notify Discord
- How to distinguish recon from confirmed vulnerabilities
- What counts as a valid finding vs a noise signal
- When to stop (e.g., after N findings, after phase complete)
```

Bad: "Recon target.com and find vulnerabilities."
Good: "Get target details for target_id=abc123, run subfinder via kali, add discovered subdomains with add_target_subdomain(), then probe live ones with httpx, and call notify_discord() if any Critical subdomains are found."

---

## Pattern: Safe State Changes

```
✅ manager.add_finding(...)
✅ TARGET_MANAGER.update_target_status(...)
✅ add_target_finding(), save_mobile_target_finding()

❌ Direct DB edits
❌ Editing plugin_data JSON manually
❌ Overwriting mobile_findings with mobile_vulnerabilities
```

Always prefer tool/manager entry points. They handle versioning, plugin-backed fields, and UI sync.
