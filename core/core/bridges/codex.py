import asyncio
import json
import logging
import os
import traceback
import time
from typing import Optional, Tuple, Dict, Any

from core.core.config import Config
from core.core.bridges.base import BaseBridge

logger = logging.getLogger("codex-bridge")

# ── GLOBAL CONCURRENCY GUARD ──────────────────────────────────────────────────
_SEMAPHORE = asyncio.Semaphore(20)

# ── LM STUDIO CONFIG FOR CODEX CLI ───────────────────────────────────────────
# Codex CLI reads OPENAI_API_BASE (or OPENAI_BASE_URL) + OPENAI_API_KEY to
# redirect its calls to any OpenAI-compatible server, including LM Studio.
# Override via Config attributes or env vars before launching emmu.
_CODEX_LMS_BASE_URL = getattr(Config, "CODEX_LMS_BASE_URL", "http://localhost:1234/v1")
_CODEX_LMS_MODEL    = getattr(Config, "CODEX_LMS_MODEL",    "deepseek/deepseek-r1-0528-qwen3-8b")


class CodexBridge(BaseBridge):
    """
    Bridge for the OpenAI Codex CLI tool redirected to a local LM Studio backend.

    Required env vars (set before launching emmu, or via Config):
        OPENAI_API_BASE  = http://localhost:<lmstudio_port>/v1   (e.g. 1234)
        OPENAI_API_KEY   = lm-studio   (any non-empty string works)

    These are injected per-subprocess so the rest of the process env is untouched.

    CLI notes:
      - Uses `codex exec` (non-interactive mode) so it exits cleanly.
      - --json streams JSONL events; we extract the final assistant_message item.
      - --skip-git-repo-check prevents hangs when cwd is not a git repo.
      - --model selects the LM Studio model by identifier.
    """

    def __init__(self):
        super().__init__(
            bridge_id="codex-bridge",
            name="Codex Bridge",
            env_key="CODEX_BRIDGE_ENABLED",
            description="OpenAI Codex CLI wired to a local LM Studio backend."
        )
        self.log_file = os.path.join(Config.LOGS_DIR, "codex.log")

    def _log(self, message: str):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        os.makedirs(Config.LOGS_DIR, exist_ok=True)
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {message}\n")

    def _build_env(self) -> dict:
        """
        Build a subprocess environment that points Codex CLI at LM Studio.
        OPENAI_API_BASE  – base URL of the OpenAI-compatible endpoint.
        OPENAI_BASE_URL  – alias used by newer SDK versions (set both to be safe).
        OPENAI_API_KEY   – must be non-empty; value is ignored by LM Studio.
        """
        env = os.environ.copy()
        env["OPENAI_API_BASE"] = _CODEX_LMS_BASE_URL   # older codex / openai-sdk
        env["OPENAI_BASE_URL"] = _CODEX_LMS_BASE_URL   # newer openai-sdk alias
        env["OPENAI_API_KEY"]  = "lm-studio"           # arbitrary non-empty value
        return env

    @staticmethod
    def _extract_response(jsonl_output: str) -> str:
        """
        Parse JSONL events from `codex exec --json` and return the last
        assistant_message text.  Falls back to the raw output if parsing fails.

        Each line is a JSON object like:
          {"type":"item.completed","item":{"item_type":"assistant_message","text":"..."}}
        """
        last_message = None
        for line in jsonl_output.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
                item = event.get("item", {})
                if item.get("item_type") == "assistant_message" and "text" in item:
                    last_message = item["text"]
            except json.JSONDecodeError:
                pass

        return last_message if last_message is not None else jsonl_output

    async def run(
        self,
        prompt: str,
        specialist_key: Optional[str] = None,
        session_id: str = "default",
    ) -> Tuple[bool, str]:

        async with _SEMAPHORE:
            self._log(f"RUN: Session={session_id}, PromptLen={len(prompt)}, "
                      f"LMS_URL={_CODEX_LMS_BASE_URL}, Model={_CODEX_LMS_MODEL}")
            start_time = time.time()

            base_persona = getattr(Config, "CAI_INSTRUCTIONS", "")
            persona = (
                f"{base_persona}\n\n"
                "AGENT-TO-AGENT BRIDGE PROTOCOL:\n"
                "1. Treat this prompt as a direct communication from another agent (emmu).\n"
                "2. Use MCP tools for environment interaction.\n"
                "3. Provide technical, high-signal responses.\n"
            )
            if specialist_key:
                persona += f"\nMODE: {specialist_key.upper()}"

            history_str = self._get_history(session_id)
            full_prompt = f"{persona}{history_str}\n\nTask: {prompt}"

            # codex exec = non-interactive mode (exits after one turn).
            # --json  → JSONL events on stdout; stderr carries progress noise.
            # --skip-git-repo-check → don't hang if cwd isn't a git repo.
            # --model → override configured model with our LM Studio identifier.
            cmd = [
                "codex", "exec",
                "--json",
                "--skip-git-repo-check",
                "--model", _CODEX_LMS_MODEL,
                full_prompt,                # prompt must come AFTER flags for exec mode
            ]

            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=Config.WORKSPACE_DIR,
                    env=self._build_env(),          # inject LM Studio vars
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                stdout_bytes, stderr_bytes = await proc.communicate()
                out_str = stdout_bytes.decode(errors="ignore").strip()

                if proc.returncode != 0:
                    err = stderr_bytes.decode(errors="ignore").strip()
                    self._log(f"FAIL (rc={proc.returncode}): {err[:300]}")
                    return False, f"codex failed (rc={proc.returncode})\n{err}"

                # Extract the final assistant message from JSONL stream.
                response_text = self._extract_response(out_str)

                self._save_history(session_id, prompt, response_text)

                duration = round(time.time() - start_time, 2)
                self._log(f"SUCCESS: Duration={duration}s, ResponseLen={len(response_text)}")

                return True, response_text

            except FileNotFoundError:
                msg = "codex binary not found. Install Codex CLI: npm install -g @openai/codex"
                self._log(f"ERROR: {msg}")
                return False, msg
            except Exception as e:
                self._log(f"ERROR: {traceback.format_exc()}")
                return False, str(e)