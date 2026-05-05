import asyncio
import json
import logging
import os
import re
import threading
import time
import traceback
from typing import Any, Optional, Tuple

from core.core.bridges.base import BaseBridge
from core.core.bridges.cli_utils import build_cli_env, install_npm_package, resolve_cli_binary
from core.core.config import Config

logger = logging.getLogger("codex-bridge")

_LOOP_SEMAPHORES = {}
_REGISTRY_LOCK = threading.Lock()


def _get_semaphore():
    """Lazily retrieve or create an asyncio.Semaphore for the current running event loop."""
    loop = asyncio.get_running_loop()
    with _REGISTRY_LOCK:
        if loop not in _LOOP_SEMAPHORES:
            try:
                limit = int(os.getenv("CODEX_MAX_CONCURRENT", "4"))
            except (TypeError, ValueError):
                limit = 4
            _LOOP_SEMAPHORES[loop] = asyncio.Semaphore(max(1, min(limit, 20)))
        return _LOOP_SEMAPHORES[loop]


class CodexBridge(BaseBridge):
    """
    Bridge for the OpenAI Codex CLI tool.

    Default mode uses native Codex CLI auth on the host.
    Optional LM Studio mode can be enabled with CODEX_USE_LM_STUDIO=true.
    """

    def __init__(self):
        super().__init__(
            bridge_id="codex-bridge",
            name="Codex Bridge",
            env_key="CODEX_BRIDGE_ENABLED",
            description="OpenAI Codex CLI using native auth by default, with optional LM Studio override.",
        )
        self.log_file = os.path.join(Config.LOGS_DIR, "codex.log")
        self.sandbox_mode = os.getenv("CODEX_SANDBOX_MODE", "workspace-write")
        self.approval_policy = os.getenv("CODEX_APPROVAL_POLICY", "never")
        self.skip_git_repo_check = (
            os.getenv("CODEX_SKIP_GIT_REPO_CHECK")
            or getattr(Config, "CODEX_SKIP_GIT_REPO_CHECK", "true")
        ).lower() == "true"
        self._configured_dirs = set()
        self._bootstrap_attempted = False
        self.backend_config = Config.get_bridge_backend_config(self.bridge_id)
        self.backend_mode = self.backend_config.get("mode", "default")
        self.custom_base_url = self.backend_config.get("base_url", "")
        self.custom_api_key = self.backend_config.get("api_key", "")
        self.model = (
            self.backend_config.get("model")
            or os.getenv("CODEX_MODEL")
            or getattr(Config, "CODEX_MODEL", "")
        )

    @staticmethod
    def _native_auth_path() -> str:
        return os.path.join(os.path.expanduser("~"), ".codex", "auth.json")

    def _has_native_auth(self) -> bool:
        return os.path.isfile(self._native_auth_path())

    def _should_prefer_native_auth(self) -> bool:
        if self.backend_mode != "default":
            return False
        forced = os.getenv("CODEX_FORCE_OPENAI_API_ENV", "").strip().lower()
        if forced in {"1", "true", "yes"}:
            return False
        return self._has_native_auth()

    def _log(self, message: str):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        os.makedirs(Config.LOGS_DIR, exist_ok=True)
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {message}\n")

    def _build_env(self) -> dict:
        """Build the subprocess environment for Codex CLI."""
        env = build_cli_env()
        if self.backend_mode == "openai-compatible":
            if self.custom_base_url:
                env["OPENAI_API_BASE"] = self.custom_base_url
                env["OPENAI_BASE_URL"] = self.custom_base_url
            env["OPENAI_API_KEY"] = self.custom_api_key or "local-llm"
        elif self._should_prefer_native_auth():
            # Prefer the user's existing Codex CLI login over generic OpenAI API env vars.
            env.pop("OPENAI_API_KEY", None)
            env.pop("OPENAI_BASE_URL", None)
            env.pop("OPENAI_API_BASE", None)
        return env

    def get_runtime_metadata(self) -> dict:
        return {
            "backend_mode": self.backend_mode,
            "backend_label": self.backend_config.get("label", "Default Codex Auth"),
            "backend_base_url": self.custom_base_url,
            "backend_model": self.model,
        }

    def _resolve_binary(self) -> Optional[str]:
        return resolve_cli_binary(["codex"], env_var="CODEX_CLI_BIN")

    async def _ensure_binary(self) -> Optional[str]:
        binary = self._resolve_binary()
        if binary or self._bootstrap_attempted:
            return binary

        if os.getenv("EMMU_AUTO_BOOTSTRAP_BRIDGES", "true").lower() != "true":
            return binary

        self._bootstrap_attempted = True
        ok, detail = await asyncio.to_thread(install_npm_package, "@openai/codex", self._build_env())
        self._log(f"BOOTSTRAP: success={ok} detail={detail[:300]}")
        return self._resolve_binary()

    async def _ensure_configured(self, binary: str, workspace_dir: Optional[str] = None):
        if workspace_dir in self._configured_dirs:
            return

        mcp_script = os.path.join(Config.BASE_DIR, "scripts", "mcp_emmu_server.py")
        env = self._build_env()
        workspace_dir = os.path.abspath(workspace_dir or Config.WORKSPACE_DIR)

        proc = await asyncio.create_subprocess_exec(
            binary,
            "mcp",
            "add",
            "emmu-core",
            "--env",
            f"PYTHONPATH={Config.BASE_DIR}",
            "--env",
            f"EMMU_MAIN_WORKSPACE={Config.WORKSPACE_DIR}",
            "--",
            "python3",
            mcp_script,
            cwd=workspace_dir,
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr_bytes = await proc.communicate()
        stderr_text = stderr_bytes.decode(errors="ignore").strip()
        if proc.returncode != 0 and "already exists" not in stderr_text.lower():
            self._log(f"WARNING: failed to add codex MCP server: {stderr_text[:300]}")

        config_dir = os.path.join(os.path.expanduser("~"), ".codex")
        os.makedirs(config_dir, exist_ok=True)
        config_path = os.path.join(config_dir, "config.toml")
        existing = ""
        if os.path.exists(config_path):
            with open(config_path, "r", encoding="utf-8") as f:
                existing = f.read()

        project_header = f'[projects."{workspace_dir}"]'
        project_block = f'{project_header}\ntrust_level = "trusted"\n'
        if project_header not in existing:
            if existing and not existing.endswith("\n"):
                existing += "\n"
            existing += "\n" + project_block
            with open(config_path, "w", encoding="utf-8") as f:
                f.write(existing)

        self._configured_dirs.add(workspace_dir)

    def _build_command(self, prompt: str, binary: Optional[str] = None, workspace_dir: Optional[str] = None) -> list[str]:
        cmd = [
            binary or self._resolve_binary() or "codex",
            "-s",
            self.sandbox_mode,
            "-a",
            self.approval_policy,
            "exec",
            "--json",
        ]
        if self.skip_git_repo_check:
            cmd.append("--skip-git-repo-check")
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

        for key in ("output_text", "text", "content", "response"):
            value = cls._extract_text(payload.get(key))
            if value:
                return value

        item = payload.get("item")
        if isinstance(item, dict):
            if item.get("item_type") in (None, "assistant_message", "message"):
                value = cls._extract_text(item.get("text") or item.get("content"))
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
        cwd: Optional[str] = None,
        on_log_chunk: Optional[callable] = None,
    ) -> Tuple[bool, str]:
        async with _get_semaphore():
            backend = self.backend_config.get("label") or (
                "native-codex-auth" if self.backend_mode == "default" else self.backend_mode
            )
            self._log(
                f"RUN: Session={session_id}, PromptLen={len(prompt)}, "
                f"Backend={backend}, Model={self.model or '<codex-default>'}, "
                f"NativeAuth={'yes' if self._has_native_auth() else 'no'}, "
                f"PreferNative={'yes' if self._should_prefer_native_auth() else 'no'}"
            )
            start_time = time.time()
            workspace_dir = os.path.abspath(cwd or Config.WORKSPACE_DIR)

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
                    "codex binary not found. Emmu attempted npm bootstrap for @openai/codex "
                    "but could not resolve the CLI. Install it or set CODEX_CLI_BIN."
                )
                self._log(f"ERROR: {msg}")
                return False, msg
            await self._ensure_configured(binary, workspace_dir=workspace_dir)
            cmd = self._build_command(full_prompt, binary=binary, workspace_dir=workspace_dir)

            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=workspace_dir,
                    env=self._build_env(),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                stdout_bytes, stderr_bytes = await proc.communicate()
                out_str = stdout_bytes.decode(errors="ignore").strip()
                err_str = stderr_bytes.decode(errors="ignore").strip()

                if proc.returncode != 0:
                    detail = err_str or out_str or "codex exited without error output"
                    self._log(f"FAIL (rc={proc.returncode}): {detail[:300]}")
                    return False, f"codex failed (rc={proc.returncode})\n{detail}"

                response_text = self._extract_response(out_str)
                if not response_text:
                    self._log(f"ERROR: codex returned an empty response. stderr={err_str[:300]!r}")
                    return False, "codex returned an empty response"

                self._save_history(session_id, prompt, response_text)
                duration = round(time.time() - start_time, 2)
                self._log(f"SUCCESS: Duration={duration}s, ResponseLen={len(response_text)}")
                return True, response_text

            except FileNotFoundError:
                msg = (
                    "codex binary not found. Emmu attempted npm bootstrap for @openai/codex "
                    "but could not resolve the CLI. Install it or set CODEX_CLI_BIN."
                )
                self._log(f"ERROR: {msg}")
                return False, msg
            except Exception as exc:
                self._log(f"ERROR: {traceback.format_exc()}")
                return False, str(exc)
