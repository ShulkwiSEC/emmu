import asyncio
import json
import logging
import os
import subprocess
import sys
import traceback
import time
from typing import Optional, Tuple

from core.core.config import Config

logger = logging.getLogger("gemini-bridge")

LOG_FILE = os.path.join(Config.LOGS_DIR, "gemini.log")


def log_gemini(message: str):
    """Write detailed logs with timestamps."""
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    os.makedirs(Config.LOGS_DIR, exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{ts}] {message}\n")


class GeminiBridge:
    _mcp_registered = False
    _installed = False
    _history = {} # Session-based history: {session_id: [{"role": "user", "content": "..."}, ...]}

    # -------------------------------------------------------
    # INSTALL + CONFIG
    # -------------------------------------------------------
    @classmethod
    async def _ensure_installed(cls):

        if cls._installed:
            log_gemini("INSTALL CHECK: gemini-cli already initialized.")
            return

        log_gemini("INSTALL CHECK: verifying gemini-cli installation...")

        try:
            proc = await asyncio.create_subprocess_exec(
                "which", "gemini-cli",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await proc.communicate()

            log_gemini(f"which gemini-cli stdout: {stdout.decode().strip()}")
            log_gemini(f"which gemini-cli stderr: {stderr.decode().strip()}")
            log_gemini(f"which gemini-cli return code: {proc.returncode}")

            if proc.returncode != 0:
                log_gemini("INSTALL: gemini-cli not found. Installing via npm...")

                install_proc = await asyncio.create_subprocess_exec(
                    "npm", "install", "-g", "@google/gemini-cli",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )

                out, err = await install_proc.communicate()

                log_gemini(f"NPM INSTALL STDOUT:\n{out.decode()}")
                log_gemini(f"NPM INSTALL STDERR:\n{err.decode()}")
                log_gemini(f"NPM INSTALL CODE: {install_proc.returncode}")

        except Exception:
            log_gemini("INSTALL EXCEPTION:\n" + traceback.format_exc())

        # ------------------------------------------------
        # CONFIGURATION
        # ------------------------------------------------

        home = os.path.expanduser("~")
        gemini_dir = os.path.join(home, ".gemini")

        log_gemini(f"CONFIG: gemini dir -> {gemini_dir}")

        os.makedirs(gemini_dir, exist_ok=True)

        settings_path = os.path.join(gemini_dir, "settings.json")

        root = Config.BASE_DIR

        settings_data = {
            "ide": {"hasSeenNudge": True},
            "mcpServers": {
                "emmu-core": {
                    "command": "python3",
                    "args": [f"{root}/scripts/mcp_emmu_server.py"],
                    "env": {"PYTHONPATH": root}
                }
            },
            # AUTH: Disabled — gemini-cli already authenticated manually, no API key needed
            # "security": {
            #     "auth": {"selectedType": "gemini-api-key"}
            # },
            "yolo": True,
            "experimental": {"enableAgents": True},
            "general": {
                "sessionRetention": {
                    "warningAcknowledged": True,
                    "enabled": True,
                    "maxAge": "30d"
                }
            }
        }

        try:

            with open(settings_path, "w") as f:
                json.dump(settings_data, f, indent=2)

            log_gemini(f"CONFIG: settings.json written -> {settings_path}")
            log_gemini("CONFIG CONTENT:\n" + json.dumps(settings_data, indent=2))

        except Exception:
            log_gemini("CONFIG WRITE ERROR:\n" + traceback.format_exc())

        # AUTH: Disabled — gemini-cli already authenticated manually, no API key needed
        # try:
        #     api_key = getattr(Config, "GEMINI_API_KEY")
        #     with open(env_path, "w") as f:
        #         f.write(f"GEMINI_API_KEY={api_key}\n")
        #     log_gemini(f"CONFIG: .env written -> {env_path}")
        # except Exception:
        #     log_gemini("ENV WRITE ERROR:\n" + traceback.format_exc())

        cls._installed = True
        log_gemini("SYSTEM: gemini-cli configuration finished.")

    # -------------------------------------------------------
    # EXECUTION
    # -------------------------------------------------------

    @classmethod
    async def run(cls, prompt: str, specialist_key: Optional[str] = None, session_id: str = "default") -> Tuple[bool, str]:
    
        start_time = time.time()

        log_gemini("----------------------------------------------------")
        log_gemini(f"NEW GEMINI RUN [Session: {session_id}]")
        log_gemini(f"Prompt length: {len(prompt)}")

        try:
        
            await cls._ensure_installed()

            env = os.environ.copy()

            base_persona = getattr(Config, "CAI_INSTRUCTIONS", "")

            persona = (
                f"{base_persona}\n\n"
                "BRIDGE INSTRUCTIONS:\n"
                "1. Use MCP tools when necessary.\n"
                "2. No filler responses.\n"
                "3. Return technical findings only.\n"
                "4. Execute actions directly.\n"
            )

            if specialist_key:
                persona += f"\nMODE: {specialist_key.upper()}"

            # ── BUILD CONTEXT FROM HISTORY ──
            history_str = ""
            if session_id not in cls._history:
                cls._history[session_id] = []
            
            # Use last 10 messages for context
            recent_history = cls._history[session_id][-10:]
            if recent_history:
                history_str = "\n\nCONVERSATION HISTORY:\n"
                for msg in recent_history:
                    role = "User" if msg["role"] == "user" else "Assistant"
                    history_str += f"{role}: {msg['content']}\n"

            full_prompt = f"{persona}{history_str}\n\nTask: {prompt}"

            cmd = [
                "gemini-cli",
                "--yolo",
                "--model", "gemini-3-flash-preview",  # you could comment this if you have payed account aka mony 💸
                "--allowed-mcp-server-names", "emmu-core",
                "--output-format", "json",
                full_prompt,
            ]

            log_gemini(f"COMMAND: {cmd}")
            log_gemini(f"CWD: {Config.WORKSPACE_DIR}")
            log_gemini("PROCESS STARTING...")

            max_retries = 3
            retry_count = 0
            backoff = 5 # Start with 5s backoff

            while retry_count < max_retries:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    env=env,
                    cwd=Config.WORKSPACE_DIR,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    stdin=asyncio.subprocess.DEVNULL,
                )

                stdout, stderr = await proc.communicate()

                out_str = stdout.decode(errors="ignore")
                err_str = stderr.decode(errors="ignore")

                log_gemini(f"PROCESS FINISHED (Attempt {retry_count + 1})")
                log_gemini(f"RETURN CODE: {proc.returncode}")
                
                # Check for 429 Too Many Requests in stderr or stdout
                if "429" in out_str or "429" in err_str or "Too Many Requests" in out_str or "Too Many Requests" in err_str or "RESOURCE_EXHAUSTED" in out_str:
                    retry_count += 1
                    if retry_count < max_retries:
                        log_gemini(f"RATE LIMIT: Hit 429, retrying in {backoff}s...")
                        await asyncio.sleep(backoff)
                        backoff *= 2
                        continue
                
                # If not a rate limit, or we're out of retries, proceed to parse
                break

            duration = round(time.time() - start_time, 2)
            log_gemini(f"EXECUTION TIME: {duration}s")

            # Extract JSON block from stdout (ignore any error lines before it)
            # Find the LAST { and FIRST } that wrap a valid json
            # Or find all and try to parse
            json_start = out_str.find("{")
            json_end = out_str.rfind("}") + 1

            if json_start == -1 or json_end == 0:
                log_gemini("RESULT: No JSON found in output.")
                # If we had a 429 and failed all retries, return that specifically
                if "429" in out_str or "429" in err_str:
                    return False, "Gemini Rate Limit Exceeded (429). Please wait a few seconds."
                return False, "No JSON output"

            json_str = out_str[json_start:json_end]

            try:
                parsed = json.loads(json_str)
            except json.JSONDecodeError as e:
                log_gemini(f"RESULT: JSON parse error: {e}")
                return False, f"JSON parse error: {e}"

            response_text = parsed.get("response", "").strip()

            if not response_text or "[EMMU_IDLE]" in response_text:
                log_gemini("RESULT: Gemini returned idle response.")
                return False, "Gemini idle"

            # ── SAVE TO HISTORY ──
            cls._history[session_id].append({"role": "user", "content": prompt})
            cls._history[session_id].append({"role": "assistant", "content": response_text})
            # Keep buffer lean (last 20 messages max)
            if len(cls._history[session_id]) > 20:
                cls._history[session_id] = cls._history[session_id][-20:]

            log_gemini("RESULT: SUCCESS")
            log_gemini(f"RESPONSE: {response_text[:300]}")
            return True, response_text

        except asyncio.TimeoutError:
            log_gemini("TIMEOUT: Gemini execution exceeded 120s.")
            return False, "Timeout"

        except Exception:
            err = traceback.format_exc()
            log_gemini("EXCEPTION OCCURRED:\n" + err)
            return False, err

    # -------------------------------------------------------
    # PARALLEL SWARM
    # -------------------------------------------------------

    @classmethod
    async def run_swarm(cls, tasks: dict) -> dict:
        log_gemini(f"SWARM START: {len(tasks)} tasks")
        async def _run_single(tid, prompt):
            log_gemini(f"SWARM TASK START: {tid}")
            success, result = await cls.run(prompt)
            log_gemini(f"SWARM TASK END: {tid} success={success}")
            return tid, result if success else f"Error: {result}"
        jobs = [asyncio.create_task(_run_single(tid, p)) for tid, p in tasks.items()]
        results = await asyncio.gather(*jobs)
        log_gemini("SWARM COMPLETE")
        return {tid: res for tid, res in results}