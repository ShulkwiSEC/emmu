# emmu System Prompt Archive

This folder mirrors the active emmu prompt surface so it can be reviewed, versioned, and updated without hunting through the codebase.

## Core prompt files

- [CAI_INSTRUCTIONS_MAIN_EMMU_SYS_PROPMT.md](c:/Users/shulkwi/Desktop/Work/emmu/templates/system_propmts/CAI_INSTRUCTIONS_MAIN_EMMU_SYS_PROPMT.md)
  Default emmu base persona from `Config.BASE_PERSONA`, plus the runtime-appended tool-awareness and human-interaction layers.
- [EMMU_BRIDGE_PROTOCOL.md](c:/Users/shulkwi/Desktop/Work/emmu/templates/system_propmts/EMMU_BRIDGE_PROTOCOL.md)
  Bridge wrapper prompt used by Codex, Gemini, and Claude bridge adapters.
- [EMMU_AGENT_FACTORY_PROMPTS.md](c:/Users/shulkwi/Desktop/Work/emmu/templates/system_propmts/EMMU_AGENT_FACTORY_PROMPTS.md)
  In-process agent prompt composition, specialist prompt pattern, and bridge parity note.
- [EMMU_OEC_CAMPAIGN_OPERATOR.md](c:/Users/shulkwi/Desktop/Work/emmu/templates/system_propmts/EMMU_OEC_CAMPAIGN_OPERATOR.md)
  Operator-facing campaign chat prompt for emmuOEC.
- [CAI_INLINE_AGENT_PROMPTS.md](c:/Users/shulkwi/Desktop/Work/emmu/templates/system_propmts/CAI_INLINE_AGENT_PROMPTS.md)
  Prompt strings that previously existed only inline in Python agent modules.

## Mirrored CAI template prompts

Direct copies from [cai/src/cai/prompts](c:/Users/shulkwi/Desktop/Work/emmu/cai/src/cai/prompts) are stored in [cai_prompt_templates](c:/Users/shulkwi/Desktop/Work/emmu/templates/system_propmts/cai_prompt_templates).

Included templates:

- `memory_analysis_agent.md`
- `reverse_engineering_agent.md`
- `subghz_agent.md`
- `system_android_app_logic_mapper.md`
- `system_android_sast.md`
- `system_blue_team_agent.md`
- `system_bug_bounter.md`
- `system_dfir_agent.md`
- `system_exploit_expert.md`
- `system_network_analyzer.md`
- `system_reasoner_supporter.md`
- `system_red_team_agent.md`
- `system_replay_attack_agent.md`
- `system_reporting_agent.md`
- `system_thought_router.md`
- `system_triage_agent.md`
- `system_use_cases.md`
- `system_web_bounty_agent.md`
- `system_web_pentester.md`
- `wifi_security_agent.md`

## Coverage notes

- The mirrored markdown templates are raw copies.
- The `EMMU_*` and `CAI_INLINE_*` files are extracted from Python source and normalized for readability.
- If a prompt changes in code, update its mirrored file here in the same change.
