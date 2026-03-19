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
    CAI_INSTRUCTIONS = os.getenv("CAI_INSTRUCTIONS")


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

    # LM-Studio
    LMSTUDIO_API_BASE = os.getenv("LMSTUDIO_API_BASE")
    LMSTUDIO_MODEL = os.getenv("LMSTUDIO_MODEL")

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

    # SHODAN_API_KEY
    SHODAN_API_KEY = os.getenv("SHODAN_API_KEY")

    # ── Path resolution (Absolute) ──────────────────────────────────────────
    # project_root/core/core/config.py -> project_root is 3 levels up
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    # Workspace Centralization
    WORKSPACE_DIR = os.getenv("EMMU_MAIN_WORKSPACE") or os.path.join(BASE_DIR, "workspace")
    ATTACHMENTS_DIR = os.path.join(WORKSPACE_DIR, "attachments")
    
    # Core Directories
    DATA_DIR = os.path.join(BASE_DIR, "data")
    OUTPUT_DIR = os.path.join(BASE_DIR, "output")
    TOOLS_DIR = os.path.join(BASE_DIR, "core/bugbounty/utils/tools/")
    WORDLISTS_DIR = os.path.join(BASE_DIR, "core/bugbounty/custom-wordlists/")
    LOGS_DIR = os.path.join(BASE_DIR, "emmu_logs")
    UNIT_TESTS_DIR = os.path.join(BASE_DIR, "unit_tests")
    DB_PATH = os.path.join(DATA_DIR, "scans.db")

    @classmethod
    def ensure_dirs(cls):
        """Ensures all required project directories and files exist with robust error handling for WSL/Windows mounts."""
        print(f"🔍 DEBUG: Initializing directories for BASE_DIR: {cls.BASE_DIR}")
        
        def _robust_mkdir(path):
            if not path: return
            if os.path.isdir(path): return
            
            try:
                # Attempt standard creation
                os.makedirs(path, exist_ok=True)
            except (FileExistsError, OSError):
                # If OSError Errno 17 happens despite exist_ok, we verify and pass
                if os.path.isdir(path):
                    return
                # If it's still not a dir, try shell fallback
                if path.startswith("/mnt/"):
                    import subprocess
                    subprocess.run(["mkdir", "-p", path], capture_output=True, check=False)

        dirs = [
            cls.WORKSPACE_DIR,
            cls.ATTACHMENTS_DIR,
            cls.DATA_DIR,
            cls.OUTPUT_DIR,
            cls.TOOLS_DIR,
            cls.LOGS_DIR,
            cls.UNIT_TESTS_DIR,
            cls.WORDLISTS_DIR,
        ]
        
        # 1. Ensure Directories
        for d in dirs:
            _robust_mkdir(d)

        # 2. Pre-initialize Files
        if not os.path.exists(cls.DB_PATH):
            try:
                # Ensure parent exists
                _robust_mkdir(os.path.dirname(cls.DB_PATH))
                # Open in append mode to touch the file
                with open(cls.DB_PATH, 'a'):
                    pass
                print(f"✅ Database initialized at {cls.DB_PATH}")
            except Exception as e:
                # If opening fails, try shell touch in WSL
                if cls.DB_PATH.startswith("/mnt/"):
                    import subprocess
                    subprocess.run(["touch", cls.DB_PATH], capture_output=True, check=False)
                
                # Check again
                if not os.path.exists(cls.DB_PATH):
                    print(f"⚠️ Warning: Could not initialize database file: {e}")
                else:
                    print(f"✅ Database initialized via shell touch at {cls.DB_PATH}")

    @classmethod
    def get(cls, key, default=None):
        """Robust attribute retriever for Config class."""
        return getattr(cls, key, default)

    # DISABLED AGENTS LIST
    @classmethod
    def get_disabled_agents(cls) -> list:
        # Re-load from env to get latest
        load_dotenv(override=True)
        raw = os.getenv("DISABLED_AGENTS", "")
        return [item.strip() for item in raw.split(",") if item.strip()]

    @classmethod
    def is_agent_disabled(cls, agent_id: str) -> bool:
        return agent_id in cls.get_disabled_agents()

    @classmethod
    def set_agent_status(cls, agent_id: str, enabled: bool):
        """Update .env to enable/disable an agent without touching its key."""
        disabled_list = cls.get_disabled_agents()
        
        if enabled:
            if agent_id in disabled_list:
                disabled_list.remove(agent_id)
        else:
            if agent_id not in disabled_list:
                disabled_list.append(agent_id)
        
        new_val = ",".join(disabled_list)
        
        # Update .env file
        env_path = os.path.join(cls.BASE_DIR, ".env")
        lines = []
        found = False
        if os.path.exists(env_path):
            with open(env_path, "r") as f:
                for line in f:
                    if line.startswith("DISABLED_AGENTS="):
                        lines.append(f"DISABLED_AGENTS={new_val}\n")
                        found = True
                    else:
                        lines.append(line)
        
        if not found:
            lines.append(f"\nDISABLED_AGENTS={new_val}\n")
            
        with open(env_path, "w") as f:
            f.writelines(lines)
        
        # Reload immediately
        os.environ["DISABLED_AGENTS"] = new_val
        load_dotenv(env_path, override=True)

    @classmethod
    def get_primary_config(cls):
        """Returns the primary (best available) LLM config as (model, api_key, base_url)."""
        if cls.GROQ_API_KEY:
            model = cls.GROQ_MODEL if cls.GROQ_MODEL.startswith("groq/") else f"groq/{cls.GROQ_MODEL}"
            return model, cls.GROQ_API_KEY, cls.GROQ_BASE_URL
        if cls.OPENROUTER_API_KEY:
            model = cls.OPENROUTER_MODEL if cls.OPENROUTER_MODEL.startswith("openrouter/") else f"openrouter/{cls.OPENROUTER_MODEL}"
            return model, cls.OPENROUTER_API_KEY, cls.OPENROUTER_BASE_URL
        if cls.OPENAI_API_KEY:
            return cls.OPENAI_MODEL or "gpt-4", cls.OPENAI_API_KEY, cls.OPENAI_BASE_URL or "https://api.openai.com/v1"
        return "default", None, None


# Path to local CAI
CAI_SRC_PATH = os.path.join(os.getcwd(), "cai", "src")
