from typing import List, Optional, Dict
import re
import asyncio
import os

from core.emmu.agents.specialists import SpecialistRegistry
from openai import AsyncOpenAI

from cai.sdk.agents import Agent, OpenAIChatCompletionsModel
from cai.tools.reconnaissance.generic_linux_command import generic_linux_command
from core.core.config import Config


class ThinkStrippingCompletions:
    def __init__(self, real_completions):
        self._real = real_completions

    async def create(self, *args, **kwargs):
        # Forward the call to the real completions object
        response = await self._real.create(*args, **kwargs)
        
        # If it's a streaming response, we don't strip here (it's handled in the model's stream loop)
        if kwargs.get("stream"):
            return response
            
        # For non-streaming, strip <think> blocks
        if hasattr(response, "choices"):
            for choice in response.choices:
                if choice.message and choice.message.content:
                    choice.message.content = re.sub(
                        r"<think>.*?</think>", 
                        "", 
                        choice.message.content, 
                        flags=re.DOTALL
                    ).strip()
                    if not choice.message.content:
                        choice.message.content = None
        return response


class ThinkStrippingChat:
    def __init__(self, real_chat):
        self.completions = ThinkStrippingCompletions(real_chat.completions)


class ThinkStrippingClient(AsyncOpenAI):
    """
    A subclass of AsyncOpenAI that automatically strips <think>...</think> blocks
    from non-streaming responses. This is specifically for DeepSeek R1 models
    that output reasoning in the main content.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.chat = ThinkStrippingChat(self.chat)

    async def _strip_think(self, response):
        """Helper for manual stripping in tests."""
        if hasattr(response, "choices"):
            for choice in response.choices:
                if choice.message and choice.message.content:
                    choice.message.content = re.sub(
                        r"<think>.*?</think>", 
                        "", 
                        choice.message.content, 
                        flags=re.DOTALL
                    ).strip()
        return response


class AgentFactory:
    # This registry defines the UI metadata for agents
    # If you add a new agent to create_fallback_agents, simply add its metadata here
    AGENT_METADATA = [
        {
            "id": "groq-agent",
            "name": "Groq Agent (High Speed)",
            "env_key": "GROQ_API_KEY",
            "description": "Uses Groq Cloud for ultra-fast inference."
        },
        {
            "id": "openrouter-agent",
            "name": "OpenRouter Agent",
            "env_key": "OPENROUTER_API_KEY",
            "description": "Gateway to various models (Claude, GPT-4, etc.) via OpenRouter."
        },
        {
            "id": "lmstudio-agent",
            "name": "LM Studio (Local)",
            "env_key": "LMSTUDIO_API_BASE",
            "description": "Connects to your local DeepSeek R1 / Qwen instances."
        }
    ]

    @classmethod
    def get_available_agents_metadata(cls) -> List[dict]:
        """Returns metadata about all possible agents this factory can create"""
        metadata = list(cls.AGENT_METADATA)
        for profile in Config.get_local_agent_profiles():
            metadata.append(
                {
                    "id": profile["id"],
                    "name": profile["name"],
                    "env_key": f"LOCAL PROFILE ({profile['service']})",
                    "description": profile.get("description")
                    or f"Custom local agent via {profile['service']} at {profile['base_url'] or 'custom endpoint'}.",
                    "has_key": True,
                }
            )
        return metadata

    @staticmethod
    def create_agent(
        name: str,
        model: str,
        api_key: Optional[str],
        base_url: Optional[str],
        instructions: str,
        mcp_servers: List = None,
        use_think_stripping: bool = False,
    ) -> Agent:
        """Base method to create a CAI agent with specific provider config"""
        # Moved imports inside to fix circular dependency
        from core.emmu.tools import (
            add_target_finding,
            get_active_targets,
            get_bug_bounty_programs,
            get_targets_by_program,
            get_target_details,
            init_mission_workspace,
            notify_discord,
            notify_user,
            record_achievement,
            record_writeup,
            search_skills_knowledge,
            start_target_scan,
            start_mobile_scan,
            get_mobile_targets,
            save_mobile_target_finding,
            set_target_program,
            get_mobile_patterns,
            add_mobile_pattern,
            get_mobile_lab_status,
            start_mobile_lab,
            stop_mobile_lab,
            mobile_adb_command,
            mobile_app_action,
            mobile_frida_command,
            mobile_collect_artifact,
            get_mobile_ai_informations,
            save_mobile_ai_information,
            get_hackerone_programs,
            get_hackerone_program_details,
            get_intigriti_programs,
            get_intigriti_program_details,
            # CTF / bridge parity tools
            list_ctf_events,
            get_ctf_event_details,
            solve_ctf_challenge,
            start_ctf_event_autosolve,
            stop_ctf_event_autosolve,
            get_ctf_event_runtime,
            get_ctf_challenge_logs,
            get_ctf_solver_playbook,
            get_ctf_challenge_snapshot,
            run_ctf_solver_command,
            delete_ctf_event,
            verify_flag,
            get_swarm_findings,
            broadcast_finding,
            get_ctf_solver_playbook_by_category,
            # emmuOEC campaign tools
            list_emmuoec_campaigns,
            get_emmuoec_campaign_details,
            create_emmuoec_campaign,
            add_emmuoec_repo_artifact,
            start_emmuoec_campaign,
            pause_emmuoec_campaign,
            resume_emmuoec_campaign,
            relaunch_emmuoec_campaign,
            delete_emmuoec_campaign,
            update_emmuoec_campaign_settings,
            get_emmuoec_campaign_logs,
            get_emmuoec_workspace_context,
            get_emmuoec_campaign_tasks,
            get_emmuoec_finding_details,
            update_emmuoec_finding,
            delete_emmuoec_finding,
            list_emmuoec_workspace_files,
            read_emmuoec_workspace_file,
            save_emmuoec_finding_exploit,
            run_emmuoec_finding_exploit,
            append_emmuoec_campaign_note,
        )

        # Ensure we have a valid base URL to prevent global env contamination
        actual_base_url = base_url if base_url else "https://api.openai.com/v1"

        client_cls = ThinkStrippingClient if use_think_stripping else AsyncOpenAI
        
        client = client_cls(
            api_key=api_key or "no-key",
            base_url=actual_base_url,
            max_retries=0,
            timeout=300.0,
        )
        # Enhance agent instructions so API-based agents act like bridges
        bridge_parity_note = (
            "\n\n[BRIDGE PARITY] This agent runs as an in-process bridge. "
            "You have access to CTF, verification, and notification tools. "
            "When solving CTF challenges: first consult `get_ctf_challenge_logs` and `get_ctf_event_details` for context, "
            "when you write or patch exploit.py / solve.py, use `run_ctf_solver_command(challenge_id, command)` to run it and inspect the real output, "
            "then use `verify_flag(challenge_id, flag)` to check flag correctness. "
            "When working on emmuOEC findings: use `get_emmuoec_finding_details(...)` to inspect the finding, "
            "`read_emmuoec_workspace_file(...)` or `list_emmuoec_workspace_files(...)` to inspect campaign files, "
            "`save_emmuoec_finding_exploit(...)` to write the current exploit, "
            "`run_emmuoec_finding_exploit(...)` to execute and debug it until the proof is real, "
            "`update_emmuoec_finding(...)` to store the final deep writeup, and "
            "`delete_emmuoec_finding(..., confirm=True)` if later evidence shows the finding is a false positive. "
            "For mobile targets, use `start_mobile_lab(...)`, `get_mobile_lab_status(...)`, `mobile_adb_command(...)`, "
            "`mobile_app_action(...)`, `mobile_frida_command(...)`, `mobile_collect_artifact(...)`, "
            "`get_mobile_ai_informations(...)`, and `save_mobile_ai_information(...)` for runtime operations and exploit tracking, "
            "and `save_mobile_target_finding(...)` to persist markdown-backed findings only after exploit evidence is real. "
            "If a flag is correct or operator visibility matters, use `broadcast_finding(task_id, agent_id, finding)`, "
            "`notify_user`, or `notify_discord` to notify operators. "
            "Prefer calling tools rather than asserting actions in plain text."
        )
        instructions = (instructions or "") + bridge_parity_note

        llm_model = OpenAIChatCompletionsModel(model=model, openai_client=client)

        return Agent(
            name=name,
            instructions=instructions,
            tools=[
                # Core enrichment & workspace tools
                search_skills_knowledge,
                generic_linux_command,
                notify_discord,
                notify_user,
                record_achievement,
                record_writeup,
                init_mission_workspace,

                # Target management
                get_active_targets,
                get_bug_bounty_programs,
                get_targets_by_program,
                start_target_scan,
                get_target_details,
                add_target_finding,
                set_target_program,
                start_mobile_scan,
                get_mobile_targets,
                save_mobile_target_finding,
                get_mobile_patterns,
                add_mobile_pattern,
                get_mobile_lab_status,
                start_mobile_lab,
                stop_mobile_lab,
                mobile_adb_command,
                mobile_app_action,
                mobile_frida_command,
                mobile_collect_artifact,
                get_mobile_ai_informations,
                save_mobile_ai_information,

                # Bug bounty platform tools
                get_hackerone_programs,
                get_hackerone_program_details,
                get_intigriti_programs,
                get_intigriti_program_details,

                # CTF parity tools (bridge-like capabilities)
                list_ctf_events,
                get_ctf_event_details,
                solve_ctf_challenge,
                start_ctf_event_autosolve,
                stop_ctf_event_autosolve,
                get_ctf_event_runtime,
                get_ctf_challenge_logs,
                get_ctf_solver_playbook,
                get_ctf_solver_playbook_by_category,
                get_ctf_challenge_snapshot,
                run_ctf_solver_command,
                delete_ctf_event,
                verify_flag,
                get_swarm_findings,
                broadcast_finding,

                # emmuOEC campaign tools
                list_emmuoec_campaigns,
                get_emmuoec_campaign_details,
                create_emmuoec_campaign,
                add_emmuoec_repo_artifact,
                start_emmuoec_campaign,
                pause_emmuoec_campaign,
                resume_emmuoec_campaign,
                relaunch_emmuoec_campaign,
                delete_emmuoec_campaign,
                update_emmuoec_campaign_settings,
                get_emmuoec_campaign_logs,
                get_emmuoec_workspace_context,
                get_emmuoec_campaign_tasks,
                get_emmuoec_finding_details,
                update_emmuoec_finding,
                delete_emmuoec_finding,
                list_emmuoec_workspace_files,
                read_emmuoec_workspace_file,
                save_emmuoec_finding_exploit,
                run_emmuoec_finding_exploit,
                append_emmuoec_campaign_note,
            ],
            mcp_servers=mcp_servers or [],
            model=llm_model, # Use the determined llm_model
        )
    
    @classmethod
    def create_cyber_agent(cls, agent_type: str, mcp_servers: List = None) -> Agent:
        """Create specialized agents based on type"""
        instructions = Config.CAI_INSTRUCTIONS
        model, api_key, base_url = Config.get_primary_config()

        if agent_type == "recon":
            name = "emmu-recon"
            instructions += "\nFocus on target discovery, subdomain enumeration, and service fingerprinting."
        elif agent_type == "exploit":
            name = "emmu-exploit"
            instructions += "\nFocus on vulnerability validation, payload generation, and exploit development."
        else:
            name = "emmu-standard"

        return cls.create_agent(
            name, model, api_key, base_url, instructions, mcp_servers
        )
    
    @classmethod
    def create_specialist(cls, key: str, mcp_servers: List = None) -> Optional[Agent]:
        """Dynamically create a specialist agent from the registry"""
        description = SpecialistRegistry.get_specialist(key)
        if not description:
            return None

        instructions = f"{Config.CAI_INSTRUCTIONS}\n\nSPECIALIST FOCUS: {description}"
        model, api_key, base_url = Config.get_primary_config()
        return cls.create_agent(
            name=f"emmu-{key}",
            model=model,
            api_key=api_key,
            base_url=base_url,
            instructions=instructions,
            mcp_servers=mcp_servers,
        )

    @classmethod
    def create_fallback_agents(cls, mcp_servers: List = None) -> List[Agent]:
        """Create the standard set of fallback agents (Groq -> OpenRouter -> Ollama -> Gemini)"""
        agents = []
        instructions = Config.CAI_INSTRUCTIONS

        # 1. Groq (Primary)
        if Config.GROQ_API_KEY and not Config.is_agent_disabled("groq-agent"):
            model = (
                Config.GROQ_MODEL
                if Config.GROQ_MODEL.startswith("groq/")
                else f"groq/{Config.GROQ_MODEL}"
            )
            agents.append(
                cls.create_agent(
                    "groq-agent",
                    model,
                    Config.GROQ_API_KEY,
                    Config.GROQ_BASE_URL,
                    instructions,
                    mcp_servers,
                )
            )

        # 2. OpenRouter (Secondary)
        if Config.OPENROUTER_API_KEY and not Config.is_agent_disabled("openrouter-agent"):
            model = (
                Config.OPENROUTER_MODEL
                if Config.OPENROUTER_MODEL.startswith("openrouter/")
                else f"openrouter/{Config.OPENROUTER_MODEL}"
            )
            agents.append(
                cls.create_agent(
                    "openrouter-agent",
                    model,
                    Config.OPENROUTER_API_KEY,
                    Config.OPENROUTER_BASE_URL,
                    instructions,
                    mcp_servers,
                )
            )

        if getattr(Config, "LMSTUDIO_API_BASE", None) and not Config.is_agent_disabled("lmstudio-agent"):
            lmstudio_url = Config.LMSTUDIO_API_BASE.rstrip("/")
            if not lmstudio_url.endswith("/v1"):
                lmstudio_url = lmstudio_url + "/v1"

            lmstudio_model = getattr(Config, "LMSTUDIO_MODEL", "qwen2.5-3b-instruct")

            agents.append(
                cls.create_agent(
                    "lmstudio-agent",
                    lmstudio_model,
                    "Dummy-api-key-wohMONJ97BltLoejgiR-to-resolve-looping-issue",
                    lmstudio_url,
                    instructions,
                    mcp_servers,
                    use_think_stripping=True,
                )
            )

        for profile in Config.get_local_agent_profiles():
            if not profile.get("enabled"):
                continue
            if Config.is_agent_disabled(profile["id"]):
                continue
            if not profile.get("base_url") or not profile.get("model"):
                continue

            agents.append(
                cls.create_agent(
                    profile["id"],
                    profile["model"],
                    profile.get("api_key") or "local-llm",
                    profile["base_url"],
                    instructions,
                    mcp_servers,
                    use_think_stripping=bool(profile.get("use_think_stripping")),
                )
            )
        return agents
