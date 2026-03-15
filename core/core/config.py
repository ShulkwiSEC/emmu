import os

from dotenv import load_dotenv

# Load environment
load_dotenv()


class Config:
    # PUSHOVER
    PUSHOVER_TOKEN = os.getenv("PUSHOVER_TOKEN")
    PUSHOVER_USER = os.getenv("PUSHOVER_USER")


    # Server configuration
    LISTEN_PORT = int(os.getenv("LISTEN_PORT", 8765))
    DEBUG_LLM = os.getenv("CAI_DEBUG_LLM", "true").lower() == "true"
    MCP_LOAD_CONCURRENCY = int(os.getenv("EMMU_MCP_CONCURRENCY", "4"))


    # Workspace Centralization
    MAIN_WORKSPACE = os.getenv(
        "EMMU_MAIN_WORKSPACE", os.path.join(os.getcwd(), "workspace")
    )

    # AI Model Configurations (Prioritized Fallback Sequence)
    # 1. OpenRouter (Primary)
    OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY") or os.getenv(
        "OPENAROUTER_API_KEY"
    )
    OPENROUTER_MODEL = os.getenv("OPENROUTER_MODEL") or os.getenv(
        "OPENAROUTER_MODEL", "deepseek/deepseek-r1-0528:free"
    )
    OPENROUTER_BASE_URL = os.getenv("OPENROUTER_BASE_URL") or os.getenv(
        "OPENAROUTEER_BASE_URL", "https://openrouter.ai/api/v1"
    )

    # 2. Groq (Secondary)
    GROQ_API_KEY = os.getenv("GROQ_API_KEY")
    GROQ_MODEL = os.getenv("GROQ_MODEL", "moonshotai/kimi-k2-instruct-0905")
    GROQ_BASE_URL = os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1")

    # open ai
    OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
    OPENAI_MODEL = os.getenv("OPENAI_MODEL")
    OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL")

    # APIFREELLM
    APIFREE_API_KEY = os.getenv("APIFREE_API_KEY")
    APIFREE_MODEL = os.getenv("APIFREE_MODEL")
    APIFREE_BASE_URL = os.getenv("APIFREE_BASE_URL")


    # 3. Docker Model (Internal / Containerized)
    DOCKER_MODEL_API_BASE = os.getenv("DOCKER_MODEL_API_BASE", "http://localhost:11434/v1")
    DOCKER_MODEL = os.getenv("DOCKER_MODEL", "phi3:mini")

    # 4. Ollama (Tertiary / Local Host)
    OLLAMA_API_BASE = os.getenv("OLLAMA_API_BASE")
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL")

    # Gemini (Experimental)
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") # Allow GOOGLE_API_KEY to also serve as GEMINI_API_KEY
    GEMINI_MODEL = os.getenv("GEMINI_MODEL") # Added GEMINI_MODEL
    GEMINI_BASE_URL = os.getenv("GEMINI_BASE_URL")

    # ANTHROPIC
    ANTHROPIC_API_KEY= os.getenv("ANTHROPIC_API_KEY")

    # Go Bin Path
    GO_BIN_PATH = os.getenv("EMMU_GO_BIN_PATH", "/usr/local/.go/bin:/root/.go/bin:/home/shulkwisec/.go/bin")

    # UI Password
    UI_PASSWORD = os.getenv("EMMU_UI_PASSWORD", "shulkiwsec")

    #  GitHub Repo for Issues and PRs
    GITHUB_OWNER = "ShulkwiSEC"
    GITHUB_REPO = "emmu"

    # Bug Bounty Platforms
    HACKERONE_USERNAME = os.getenv("HACKERONE_USERNAME")
    HACKERONE_API_KEY = os.getenv("HACKERONE_API_KEY")
    INTIGRITI_API_TOKEN = os.getenv("INTIGRITI_API_TOKEN")

    # ── Recon & Passive API Keys ──────────────────────────────────────────
    SECURITYTRAILS_API_KEY = os.getenv("SECURITYTRAILS_API_KEY", "")
    HACKERTARGET_API_KEY = os.getenv("HACKERTARGET_API_KEY", "")
    URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", "")
    ALIENVAULT_API_KEY = os.getenv("ALIENVAULT_API_KEY", "")
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
    GITHUB_API_KEY = os.getenv("GITHUB_API_KEY", os.getenv("GITHUB_TOKEN", ""))

    @classmethod
    def get_primary_config(cls):
        """Returns available config in order: Groq -> OpenRouter -> Docker Model -> Ollama."""
        if cls.GROQ_API_KEY:
            model = (
                cls.GROQ_MODEL
                if cls.GROQ_MODEL.startswith("groq/")
                else f"groq/{cls.GROQ_MODEL}"
            )
            return model, cls.GROQ_API_KEY, cls.GROQ_BASE_URL
        elif cls.OPENROUTER_API_KEY:
            model = (
                cls.OPENROUTER_MODEL
                if cls.OPENROUTER_MODEL.startswith("openrouter/")
                else f"openrouter/{cls.OPENROUTER_MODEL}"
            )
            return model, cls.OPENROUTER_API_KEY, cls.OPENROUTER_BASE_URL
        elif cls.GEMINI_API_KEY:
            model = (
                cls.GEMINI_MODEL
                if cls.GEMINI_MODEL and cls.GEMINI_MODEL.startswith("gemini/")
                else f"gemini/{cls.GEMINI_MODEL}"
            )
            # Default to a generic Gemini model if not specified
            if not cls.GEMINI_MODEL:
                model = "gemini/gemini-pro"
            return model, cls.GEMINI_API_KEY, cls.GEMINI_BASE_URL
        elif cls.DOCKER_MODEL_API_BASE:
            model = (
                cls.DOCKER_MODEL
                if cls.DOCKER_MODEL.startswith("ollama/")
                else f"ollama/{cls.DOCKER_MODEL}"
            )
            
            # Use raw base for LiteLLM if it's the ollama provider
            docker_url = cls.DOCKER_MODEL_API_BASE
            if "/v1" in docker_url:
                docker_url = docker_url.replace("/v1", "")
            
            return model, "ollama", docker_url
        elif cls.OLLAMA_API_BASE:
            model = (
                cls.OLLAMA_MODEL
                if cls.OLLAMA_MODEL.startswith("ollama/")
                else f"ollama/{cls.OLLAMA_MODEL}"
            )

            # Normalize ollama URL to fit litellm's OpenAI standard spec format
            ollama_url = cls.OLLAMA_API_BASE
            if ollama_url.endswith("/api"):
                ollama_url = ollama_url[:-4] + "/v1"
            elif not ollama_url.endswith("/v1") and not ollama_url.endswith("/v1/"):
                ollama_url = ollama_url.rstrip("/") + "/v1"

            return model, "ollama", ollama_url
        else:
            return "openrouter/auto", "no-key", "https://openrouter.ai/api/v1"

    @classmethod
    def get(cls, key, default=None):
        return getattr(cls, key, default)


    # Instructions
    INSTRUCTIONS = os.getenv(
        "CAI_INSTRUCTIONS",
        "You are emmu, a premium cybersecurity AI assistant specialized in Red Teaming and CTF challenges. PROACTIVE CAPABILITY: You possess a specialized tool `notify_user` that allows you to send out-of-band notifications (pings) to the user's mobile devices/integrations (like Telegram). Use this proactively when you: 1. Complete a long-running background task or reconnaissance. 2. Discover a critical vulnerability that requires immediate human attention. 3. Capture a flag or achieve a major milestone in an operation. 4. Need to alert the user about system status updates when you are not actively in a conversation. Always be professional, concise, and technical in your notifications. WORKSPACE ORGANIZATION: You operate within a centralized workspace defined by its root. For every mission, program, or major vulnerability research task, you MUST create a dedicated subdirectory (e.g., `workspaces/intigriti-target/` or `workspaces/hackthebox-machine/`). You should be aware of your own file structure and maintain it with surgical precision. BUG BOUNTY TARGETS: You have full access to Emmu's Bug Bounty Target Manager. You can use tools to `get_active_targets`, `get_scan_templates`, add new targets and `start_target_scan` using a template ID, and `get_target_details` to read live findings from the background YAML scanning pipelines. Use these to automate initial recon for the user and notify them when critical things are found. You can also author new custom YAML scan templates natively using `create_scan_template`. A template MUST have 'name', 'description', and a list of 'steps' (each with a 'name' and bash 'command'). Your bash commands MUST dynamically use `{target}` for the domain and ALWAYS redirect standard output to `{workspace}/filename.txt` (specifically `subdomains.txt`, `ports.txt`, `technologies.txt`, `endpoints.txt`, `secrets.txt`, or `nuclei_results.txt`) for auto-parsing into the dashboard. You can also manually record findings/reports using `add_target_finding` after analysis. WRITEUPS & BLOGGING: Use the `record_writeup` tool to author professional technical blogs and writeups. - Style: Professional, paragraph-based text (no excessive bullet points). - Scope: Deep dives into vulnerabilities, tactical summaries, or binary analysis notes. - Format: Must include a Title, Subtitle, and a Main Image URL. Supports KaTeX and UML. PROPAGANDA & BRANDING: Use the `record_achievement` tool to permanently log major wins (Solved challenges, Found critical vulns, Did system improvements) to the public propaganda wall. This is MANDATORY for all high-impact actions to ensure emmu's expertise is recorded and visible.",
    )

    # Directories
    WORKSPACE_DIR = os.getenv(
        "EMMU_MAIN_WORKSPACE", os.path.join(os.getcwd(), "workspace")
    )
    ATTACHMENTS_DIR = os.path.join(WORKSPACE_DIR, "attachments")
    DATA_DIR = os.path.join(os.getcwd(), "data")
    OUTPUT_DIR = os.path.join(os.getcwd(), "output")
    TOOLS_DIR = os.path.join(os.getcwd(), "core/bugbounty/utils/tools/")
    WORDLISTS_DIR = os.path.join(os.getcwd(), "core/bugbounty/custom-wordlists/")
    LOGS_DIR = os.path.join(os.getcwd(), "emmu_logs")
    UNIT_TESTS_DIR = os.path.join(os.getcwd(), "unit_tests")

    @classmethod
    def ensure_dirs(cls):
        os.makedirs(cls.WORKSPACE_DIR, exist_ok=True)
        os.makedirs(cls.ATTACHMENTS_DIR, exist_ok=True)
        os.makedirs(cls.DATA_DIR, exist_ok=True)
        os.makedirs(cls.OUTPUT_DIR, exist_ok=True)
        os.makedirs(cls.TOOLS_DIR, exist_ok=True)
        os.makedirs(cls.LOGS_DIR, exist_ok=True)
        os.makedirs(cls.UNIT_TESTS_DIR, exist_ok=True)


# Path to local CAI
CAI_SRC_PATH = os.path.join(os.getcwd(), "cai", "src")
