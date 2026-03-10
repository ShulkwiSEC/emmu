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
        env_path = os.path.join(gemini_dir, ".env")

        root = "/mnt/c/Users/shulkwi/Desktop/Work/emmu"

        settings_data = {
            "ide": {"hasSeenNudge": True},
            "mcpServers": {
                "emmu-core": {
                    "command": "python3",
                    "args": [f"{root}/scripts/mcp_emmu_server.py"],
                    "env": {"PYTHONPATH": root}
                }
            },
            "security": {
                "auth": {"selectedType": "gemini-api-key"}
            },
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

        try:

            api_key = getattr(Config, "GEMINI_API_KEY")

            with open(env_path, "w") as f:
                f.write(f"GEMINI_API_KEY={api_key}\n")

            log_gemini(f"CONFIG: .env written -> {env_path}")

        except Exception:
            log_gemini("ENV WRITE ERROR:\n" + traceback.format_exc())

        cls._installed = True
        log_gemini("SYSTEM: gemini-cli configuration finished.")

    # -------------------------------------------------------
    # EXECUTION
    # -------------------------------------------------------

    @classmethod
    async def run(cls, prompt: str, specialist_key: Optional[str] = None) -> Tuple[bool, str]:

        start_time = time.time()

        log_gemini("----------------------------------------------------")
        log_gemini("NEW GEMINI RUN")
        log_gemini(f"Prompt length: {len(prompt)}")

        try:

            await cls._ensure_installed()

            env = os.environ.copy()

            env["GEMINI_API_KEY"] = getattr(Config, "GEMINI_API_KEY")
            env["GEMINI_MODEL"] = getattr(Config, "GEMINI_MODEL", "gemini-2.0-flash")

            log_gemini(f"ENV MODEL: {env['GEMINI_MODEL']}")
            log_gemini(f"ENV KEY SET: {'GEMINI_API_KEY' in env}")

            base_persona = getattr(Config, "INSTRUCTIONS", "")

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

            safe_prompt = f"{persona}\n\nTask: {prompt}".replace('"', '\\"')

            full_cmd = f'/usr/bin/gemini-cli --yolo --allowed-mcp-server-names emmu-core --output-format text "{safe_prompt}"'

            log_gemini(f"COMMAND: {full_cmd}")
            log_gemini("PROCESS STARTING...")

            proc = await asyncio.create_subprocess_exec(
                "bash", "-c", full_cmd,
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                timeout=100,
            )

            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=None)

            out_str = stdout.decode(errors="ignore")
            err_str = stderr.decode(errors="ignore")

            log_gemini("PROCESS FINISHED")
            log_gemini(f"RETURN CODE: {proc.returncode}")

            log_gemini("STDOUT FULL:\n" + out_str)
            log_gemini("STDERR FULL:\n" + err_str)

            duration = round(time.time() - start_time, 2)
            log_gemini(f"EXECUTION TIME: {duration}s")

            if proc.returncode == 0:

                if not out_str.strip() or "[EMMU_IDLE]" in out_str:

                    log_gemini("RESULT: Gemini returned idle response.")
                    return False, "Gemini idle"

                log_gemini("RESULT: SUCCESS")
                return True, out_str

            else:

                log_gemini("RESULT: FAILURE")
                return False, err_str

        except asyncio.TimeoutError:

            log_gemini("TIMEOUT: Gemini execution exceeded 100s.")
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