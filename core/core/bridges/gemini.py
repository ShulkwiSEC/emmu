import asyncio
import json
import logging
import os
import traceback
import time
from typing import Optional, Tuple, Dict, Any

from core.core.config import Config
from core.core.bridges.base import BaseBridge

logger = logging.getLogger("gemini-bridge")

# ── GLOBAL CONCURRENCY GUARD ──────────────────────────────────────────────────
_SEMAPHORE = asyncio.Semaphore(20)  # Allow parallel challenge solving
_INSTALL_LOCK = asyncio.Lock()

class GeminiCLIBridge(BaseBridge):
    """
    Refactored Gemini CLI Bridge using agent-to-agent patterns.
    Moves away from stateless non-interactive prompts to session-aware execution.
    """
    
    def __init__(self):
        super().__init__(
            bridge_id="gemini-cli",
            name="Gemini CLI Bridge (Master)",
            env_key="GEMINI_BRIDGE_ENABLED",
            description="The primary reasoning engine using Google's official CLI tool."
        )
        self._installed = False
        self.log_file = os.path.join(Config.LOGS_DIR, "gemini.log")

    def _log(self, message: str):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        os.makedirs(Config.LOGS_DIR, exist_ok=True)
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {message}\n")

    async def _ensure_installed(self):
        async with _INSTALL_LOCK:
            if self._installed:
                return

            self._log("INSTALL CHECK: verifying gemini-cli installation...")
            try:
                proc = await asyncio.create_subprocess_exec(
                    "which", "gemini-cli",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await proc.communicate()
                if proc.returncode != 0:
                    self._log("INSTALL: gemini-cli not found. Installing via npm...")
                    install_proc = await asyncio.create_subprocess_exec(
                        "npm", "install", "-g", "@google/gemini-cli",
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    await install_proc.communicate()
            except Exception:
                self._log("INSTALL EXCEPTION:\n" + traceback.format_exc())

            # Configure settings.json for gemini-cli
            home = os.path.expanduser("~")
            gemini_dir = os.path.join(home, ".gemini")
            os.makedirs(gemini_dir, exist_ok=True)
            settings_path = os.path.join(gemini_dir, "settings.json")
            
            settings_data = {
                "ide": {"hasSeenNudge": True},
                "mcpServers": {
                    "emmu-core": {
                        "command": "python3",
                        "args": [f"{Config.BASE_DIR}/scripts/mcp_emmu_server.py"],
                        "env": {"PYTHONPATH": Config.BASE_DIR},
                    }
                },
                "yolo": True,
                "experimental": {"enableAgents": True},
                "general": {
                    "sessionRetention": {"enabled": True},
                },
            }
            with open(settings_path, "w") as f:
                json.dump(settings_data, f, indent=2)

            self._installed = True

    async def run(
        self,
        prompt: str,
        specialist_key: Optional[str] = None,
        session_id: str = "default",
    ) -> Tuple[bool, str]:

        async with _SEMAPHORE:
            await self._ensure_installed()
            
            self._log(f"RUN: Session={session_id}, PromptLen={len(prompt)}")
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

            cmd = [
                "gemini-cli",
                "--yolo",
                "--model", "gemini-3-flash-preview",
                "--allowed-mcp-server-names", "emmu-core",
                "--output-format", "json",
                full_prompt,
            ]

            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=Config.WORKSPACE_DIR,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                stdout_bytes, stderr_bytes = await proc.communicate()
                out_str = stdout_bytes.decode(errors="ignore")
                
                if proc.returncode != 0:
                    return False, f"gemini-cli failed with code {proc.returncode}"

                # Extract JSON response
                json_obj = None
                search_start = 0
                while True:
                    json_start = out_str.find("{", search_start)
                    if json_start == -1: break
                    json_end = out_str.rfind("}") + 1
                    try:
                        json_obj = json.loads(out_str[json_start:json_end])
                        break
                    except json.JSONDecodeError:
                        search_start = json_start + 1

                if not json_obj:
                    return False, "Failed to parse JSON from gemini-cli"

                response_text = json_obj.get("response", "").strip()
                self._save_history(session_id, prompt, response_text)
                
                duration = round(time.time() - start_time, 2)
                self._log(f"SUCCESS: Duration={duration}s")
                
                return True, response_text

            except Exception as e:
                self._log(f"ERROR: {str(e)}")
                return False, str(e)
