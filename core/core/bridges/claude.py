import asyncio
import json
import logging
import os
import traceback
import time
from typing import Optional, Tuple, Dict, Any

from core.core.config import Config
from core.core.bridges.base import BaseBridge

logger = logging.getLogger("claude-bridge")

# ── GLOBAL CONCURRENCY GUARD ──────────────────────────────────────────────────
_SEMAPHORE = asyncio.Semaphore(20)

# ── LM STUDIO CONFIG FOR CLAUDE CLI ──────────────────────────────────────────
# Claude Code CLI respects these env vars to redirect to any OpenAI-compatible backend.
# Set CLAUDE_LMS_BASE_URL and CLAUDE_LMS_MODEL in your environment or Config to override.
_CLAUDE_LMS_BASE_URL = getattr(Config, "CLAUDE_LMS_BASE_URL", "http://localhost:1234")
_CLAUDE_LMS_MODEL    = getattr(Config, "CLAUDE_LMS_MODEL",    "deepseek/deepseek-r1-0528-qwen3-8b")


class ClaudeCodeBridge(BaseBridge):
    """
    Bridge for Anthropic's Claude Code CLI tool redirected to a local
    LM Studio backend.

    Required env vars (set before launching emmu, or via Config):
        ANTHROPIC_BASE_URL  = http://localhost:<lmstudio_port>   (e.g. 25553 or 1234)
        ANTHROPIC_AUTH_TOKEN = lmstudio   (any non-empty string works)

    These are injected per-subprocess so the rest of the process env is untouched.
    """

    def __init__(self):
        super().__init__(
            bridge_id="claude-code",
            name="Claude Code Bridge",
            env_key="CLAUDE_CODE_ENABLED",
            description="Anthropic's Claude Code CLI wired to a local LM Studio backend."
        )
        self.log_file = os.path.join(Config.LOGS_DIR, "claude.log")

    def _log(self, message: str):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        os.makedirs(Config.LOGS_DIR, exist_ok=True)
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {message}\n")

    def _build_env(self) -> dict:
        """
        Build a subprocess environment that points the Claude CLI at LM Studio.
        ANTHROPIC_BASE_URL + ANTHROPIC_AUTH_TOKEN are the two vars Claude Code
        reads to redirect its API calls.
        """
        env = os.environ.copy()
        env["ANTHROPIC_BASE_URL"]   = _CLAUDE_LMS_BASE_URL
        env["ANTHROPIC_AUTH_TOKEN"] = "lmstudio"   # value is arbitrary; must be non-empty
        return env

    async def run(
        self,
        prompt: str,
        specialist_key: Optional[str] = None,
        session_id: str = "default",
    ) -> Tuple[bool, str]:

        async with _SEMAPHORE:
            self._log(f"RUN: Session={session_id}, PromptLen={len(prompt)}, "
                      f"LMS_URL={_CLAUDE_LMS_BASE_URL}, Model={_CLAUDE_LMS_MODEL}")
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

            # claude -p prints output and exits (non-interactive).
            # --model routes to the LM Studio model by identifier.
            cmd = [
                "claude",
                "-p",           # print / non-interactive
                full_prompt,
                "--model", _CLAUDE_LMS_MODEL,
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
                    return False, f"claude failed (rc={proc.returncode})\n{err}"

                # Try to unwrap a JSON envelope {\"response\": \"...\"}; fall back to raw text.
                response_text = out_str
                search_start = 0
                while True:
                    json_start = out_str.find("{", search_start)
                    if json_start == -1:
                        break
                    json_end = out_str.rfind("}") + 1
                    try:
                        obj = json.loads(out_str[json_start:json_end])
                        if "response" in obj:
                            response_text = obj["response"].strip()
                        break
                    except json.JSONDecodeError:
                        search_start = json_start + 1

                self._save_history(session_id, prompt, response_text)

                duration = round(time.time() - start_time, 2)
                self._log(f"SUCCESS: Duration={duration}s, ResponseLen={len(response_text)}")

                return True, response_text

            except FileNotFoundError:
                msg = "claude binary not found. Install Claude Code CLI: npm install -g @anthropic-ai/claude-code"
                self._log(f"ERROR: {msg}")
                return False, msg
            except Exception as e:
                self._log(f"ERROR: {traceback.format_exc()}")
                return False, str(e)