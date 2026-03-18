from typing import List, Optional
import re
import asyncio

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
        from core.emmu.tools import (add_target_finding, get_active_targets,
                                get_target_details, init_mission_workspace,
                                notify_user, record_achievement, record_writeup,
                                search_skills_knowledge, start_target_scan,
                                start_mobile_scan, get_mobile_targets,
                                get_mobile_patterns, add_mobile_pattern,
                                get_hackerone_programs,get_hackerone_program_details,
                                get_intigriti_programs,get_intigriti_program_details,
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
        llm_model = OpenAIChatCompletionsModel(model=model, openai_client=client)

        return Agent(
            name=name,
            instructions=instructions,
            tools=[
                search_skills_knowledge,
                generic_linux_command,
                notify_user,
                record_achievement,
                record_writeup,
                init_mission_workspace,
                get_active_targets,
                start_target_scan,
                get_target_details,
                add_target_finding,
                start_mobile_scan,
                get_mobile_targets,
                get_mobile_patterns,
                add_mobile_pattern,
                # --- Bug Bounty Platform Tools ---
                get_hackerone_programs,
                get_hackerone_program_details,
                get_intigriti_programs,
                get_intigriti_program_details,
                
            ],
            mcp_servers=mcp_servers or [],
            model=llm_model, # Use the determined llm_model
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
    def create_fallback_agents(cls, mcp_servers: List = None) -> List[Agent]:
        """Create the standard set of fallback agents (Groq -> OpenRouter -> Ollama -> Gemini)"""
        agents = []
        instructions = Config.CAI_INSTRUCTIONS

        # 1. Groq (Primary)
        if Config.GROQ_API_KEY:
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
        if Config.OPENROUTER_API_KEY:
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

        # # 3. Docker Model (Internal Containerized Fallback)
        # if Config.DOCKER_MODEL_API_BASE:
        #     docker_url = Config.DOCKER_MODEL_API_BASE
        #     if docker_url.endswith("/api"):
        #         docker_url = docker_url[:-4] + "/v1"
        #     elif not docker_url.endswith("/v1") and not docker_url.endswith("/v1/"):
        #         docker_url = docker_url.rstrip("/") + "/v1"

        #     model = (
        #         Config.DOCKER_MODEL
        #         if Config.DOCKER_MODEL.startswith("ollama/")
        #         else f"ollama/{Config.DOCKER_MODEL}"
        #     )
        #     agents.append(
        #         cls.create_agent(
        #             "docker-model-agent",
        #             model,
        #             "ollama",
        #             docker_url,
        #             instructions,
        #             mcp_servers,
        #         )
        #     )

        # # 4. Ollama (Tertiary Local Fallback)
        # if Config.OLLAMA_API_BASE:
        #     ollama_url = Config.OLLAMA_API_BASE
        #     if ollama_url.endswith("/api"):
        #         ollama_url = ollama_url[:-4] + "/v1"
        #     elif not ollama_url.endswith("/v1") and not ollama_url.endswith("/v1/"):
        #         ollama_url = ollama_url.rstrip("/") + "/v1"

        #     model = (
        #         Config.OLLAMA_MODEL
        #         if Config.OLLAMA_MODEL.startswith("ollama/")
        #         else f"ollama/{Config.OLLAMA_MODEL}"
        #     )
        #     agents.append(
        #         cls.create_agent(
        #             "ollama-agent",
        #             model,
        #             "ollama",
        #             ollama_url,
        #             instructions,
        #             mcp_servers,
        #         )
        #     )

        if getattr(Config, "LMSTUDIO_API_BASE", None):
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
        # 5. OpenAI Agent (New)
        if Config.OPENAI_API_KEY:
            openai_model = Config.OPENAI_MODEL or "gpt-4"
            agents.append(
                cls.create_agent(
                    "openai-agent",
                    openai_model,
                    Config.OPENAI_API_KEY,
                    Config.OPENAI_BASE_URL or "https://api.openai.com/v1",
                    instructions,
                    mcp_servers,
                )
            )
        # 6. ApiFreeLLM (Completely Free)
        if Config.APIFREE_API_KEY:
            apifree_model = Config.APIFREE_MODEL or "default"
            agents.append(
                cls.create_agent(
                    "apifreellm-agent",
                    apifree_model,
                    Config.APIFREE_API_KEY,
                    Config.APIFREE_BASE_URL or "https://apifreellm.com/api/v1/",
                    instructions,
                    mcp_servers,
                )
            )

        # 4. Gemini (Experimental)
        # keep it commented cuz its have problem (its just keep looping and not return any response)
 
        # if Config.GEMINI_API_KEY:
        #     model = (
        #         Config.GEMINI_MODEL
        #         if Config.GEMINI_MODEL and Config.GEMINI_MODEL.startswith("gemini/")
        #         else f"gemini/{Config.GEMINI_MODEL or 'gemini-pro'}"
        #     )
        #     agents.append(
        #         cls.create_agent(
        #             "gemini-agent",
        #             model,
        #             Config.GEMINI_API_KEY,
        #             Config.GEMINI_BASE_URL,
        #             instructions,
        #             mcp_servers,
        #         )
        #     )

        return agents
