import asyncio
import json
import logging
import os
import threading
import time
import traceback
from typing import Any, Optional, Tuple

from core.core.bridges.base import BaseBridge
from core.core.bridges.cli_utils import build_cli_env, install_npm_package, resolve_cli_binary
from core.core.config import Config

logger = logging.getLogger("claude-bridge")

_LOOP_SEMAPHORES = {}
_REGISTRY_LOCK = threading.Lock()


def _get_semaphore():
    """Lazily retrieve or create an asyncio.Semaphore for the current running event loop."""
    loop = asyncio.get_running_loop()
    with _REGISTRY_LOCK:
        if loop not in _LOOP_SEMAPHORES:
            _LOOP_SEMAPHORES[loop] = asyncio.Semaphore(20)
        return _LOOP_SEMAPHORES[loop]


class ClaudeCodeBridge(BaseBridge):
    """
    Bridge for Claude Code CLI.

    Default mode uses native Claude auth on the host.
    Optional LM Studio mode can be enabled with CLAUDE_USE_LM_STUDIO=true.
    """

    def __init__(self):
        super().__init__(
            bridge_id="claude-code",
            name="Claude Code Bridge",
            env_key="CLAUDE_CODE_ENABLED",
            description="Claude Code CLI using native auth by default, with optional LM Studio override.",
        )
        self.log_file = os.path.join(Config.LOGS_DIR, "claude.log")
        self.use_lm_studio = (
            os.getenv("CLAUDE_USE_LM_STUDIO")
            or getattr(Config, "CLAUDE_USE_LM_STUDIO", "false")
        ).lower() == "true"
        self.lms_base_url = getattr(Config, "CLAUDE_LMS_BASE_URL", "http://localhost:1234")
        self.lms_model = getattr(Config, "CLAUDE_LMS_MODEL", "deepseek/deepseek-r1-0528-qwen3-8b")
        self.model = (
            os.getenv("CLAUDE_CODE_MODEL")
            or getattr(Config, "CLAUDE_CODE_MODEL", "")
            or (self.lms_model if self.use_lm_studio else "")
        )
        self.permission_mode = os.getenv("CLAUDE_PERMISSION_MODE", "bypassPermissions")
        self.output_format = os.getenv("CLAUDE_OUTPUT_FORMAT", "text")
        self.workspace_dir = Config.WORKSPACE_DIR
        self.mcp_config_path = os.path.join(Config.LOGS_DIR, "claude_mcp_config.json")
        self._bootstrap_attempted = False

    def _log(self, message: str):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        os.makedirs(Config.LOGS_DIR, exist_ok=True)
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {message}\n")

    def _build_env(self) -> dict:
        env = build_cli_env()
        if self.use_lm_studio:
            # Respect any user-provided environment overrides first (useful when launching
            # emmu from an environment that already configured LM Studio). Only set defaults
            # when the variables are not present.
            env.setdefault("ANTHROPIC_BASE_URL", os.environ.get("ANTHROPIC_BASE_URL", self.lms_base_url))
            env.setdefault("ANTHROPIC_AUTH_TOKEN", os.environ.get("ANTHROPIC_AUTH_TOKEN", "lmstudio"))
            # Log which LM Studio endpoint we will attempt to use and whether a token was present.
            logger.debug(
                f"LM Studio mode active. Using ANTHROPIC_BASE_URL={env.get('ANTHROPIC_BASE_URL')} "
                f"ANON_TOKEN_SET={'ANTHROPIC_AUTH_TOKEN' in env and bool(env.get('ANTHROPIC_AUTH_TOKEN'))}"
            )
        return env

    def _resolve_binary(self) -> Optional[str]:
        return resolve_cli_binary(["claude"], env_var="CLAUDE_CLI_BIN")

    async def _ensure_binary(self) -> Optional[str]:
        binary = self._resolve_binary()
        if binary or self._bootstrap_attempted:
            return binary
        if os.getenv("EMMU_AUTO_BOOTSTRAP_BRIDGES", "true").lower() != "true":
            return binary

        self._bootstrap_attempted = True
        ok, detail = await asyncio.to_thread(install_npm_package, "@anthropic-ai/claude-code", self._build_env())
        self._log(f"BOOTSTRAP: success={ok} detail={detail[:300]}")
        return self._resolve_binary()

    def _ensure_mcp_config(self) -> str:
        os.makedirs(Config.LOGS_DIR, exist_ok=True)
        config = {
            "mcpServers": {
                "emmu-core": {
                    "command": "python3",
                    "args": [os.path.join(Config.BASE_DIR, "scripts", "mcp_emmu_server.py")],
                    "env": {
                        "PYTHONPATH": Config.BASE_DIR,
                        "EMMU_MAIN_WORKSPACE": Config.WORKSPACE_DIR,
                    },
                }
            }
        }
        with open(self.mcp_config_path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        return self.mcp_config_path

    def _build_command(self, prompt: str, binary: Optional[str] = None) -> list[str]:
        mcp_config = self._ensure_mcp_config()
        cmd = [
            binary or self._resolve_binary() or "claude",
            "--print",
            "--output-format",
            self.output_format,
            "--permission-mode",
            self.permission_mode,
            "--add-dir",
            self.workspace_dir,
            "--mcp-config",
            mcp_config,
            "--strict-mcp-config",
        ]
        if self.model:
            cmd.extend(["--model", self.model])
        cmd.append(prompt)
        return cmd

    @classmethod
    def _extract_text(cls, payload: Any) -> str:
        if payload is None:
            return ""
        if isinstance(payload, str):
            return payload.strip()
        if isinstance(payload, list):
            parts = [cls._extract_text(item) for item in payload]
            return "\n".join(part for part in parts if part).strip()
        if not isinstance(payload, dict):
            return str(payload).strip()

        for key in ("result", "response", "content", "text", "output"):
            value = cls._extract_text(payload.get(key))
            if value:
                return value

        message = payload.get("message")
        if isinstance(message, dict):
            value = cls._extract_text(message.get("content") or message.get("text"))
            if value:
                return value

        return ""

    @classmethod
    def _extract_response(cls, raw_output: str) -> str:
        raw_output = (raw_output or "").strip()
        if not raw_output:
            return ""

        extracted = []
        for line in raw_output.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue

            response = cls._extract_text(payload)
            if response:
                extracted.append(response)

        if extracted:
            return extracted[-1]

        try:
            payload = json.loads(raw_output)
        except json.JSONDecodeError:
            return raw_output

        response = cls._extract_text(payload)
        return response or raw_output

    async def run(
        self,
        prompt: str,
        specialist_key: Optional[str] = None,
        session_id: str = "default",
    ) -> Tuple[bool, str]:
        async with _get_semaphore():
            backend = "lm-studio" if self.use_lm_studio else "native-claude-auth"
            self._log(
                f"RUN: Session={session_id}, PromptLen={len(prompt)}, "
                f"Backend={backend}, Model={self.model or '<claude-default>'}"
            )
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
            binary = await self._ensure_binary()
            if not binary:
                msg = (
                    "claude binary not found. Emmu attempted npm bootstrap for @anthropic-ai/claude-code "
                    "but could not resolve the CLI. Install it or set CLAUDE_CLI_BIN."
                )
                self._log(f"ERROR: {msg}")
                return False, msg
            cmd = self._build_command(full_prompt, binary=binary)

            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=Config.WORKSPACE_DIR,
                    env=self._build_env(),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                stdout_bytes, stderr_bytes = await proc.communicate()
                out_str = stdout_bytes.decode(errors="ignore").strip()
                err_str = stderr_bytes.decode(errors="ignore").strip()

                if proc.returncode != 0:
                    detail = err_str or out_str or "claude exited without error output"
                    self._log(f"FAIL (rc={proc.returncode}): {detail[:300]}")
                    return False, f"claude failed (rc={proc.returncode})\n{detail}"

                response_text = self._extract_response(out_str)
                if not response_text:
                    self._log(
                        "ERROR: claude returned an empty response. "
                        f"stdout={out_str[:300]!r} stderr={err_str[:300]!r}"
                    )
                    return False, "claude returned an empty response"

                self._save_history(session_id, prompt, response_text)
                duration = round(time.time() - start_time, 2)
                self._log(f"SUCCESS: Duration={duration}s, ResponseLen={len(response_text)}")
                return True, response_text

            except FileNotFoundError:
                msg = (
                    "claude binary not found. Emmu attempted npm bootstrap for @anthropic-ai/claude-code "
                    "but could not resolve the CLI. Install it or set CLAUDE_CLI_BIN."
                )
                self._log(f"ERROR: {msg}")
                return False, msg
            except Exception as exc:
                self._log(f"ERROR: {traceback.format_exc()}")
                return False, str(exc)
