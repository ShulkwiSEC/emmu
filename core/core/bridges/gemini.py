import asyncio
import json
import logging
import os
import threading
import time
from typing import Any, Optional, Tuple

from core.core.bridges.base import BaseBridge
from core.core.bridges.cli_utils import build_cli_env, install_npm_package, resolve_cli_binary
from core.core.config import Config

logger = logging.getLogger("gemini-bridge")

_LOOP_LOCKS = {}
_LOOP_SEMAPHORES = {}
_REGISTRY_LOCK = threading.Lock()


def _get_install_lock():
    """Lazily retrieve or create an asyncio.Lock for the current running event loop."""
    loop = asyncio.get_running_loop()
    with _REGISTRY_LOCK:
        if loop not in _LOOP_LOCKS:
            _LOOP_LOCKS[loop] = asyncio.Lock()
        return _LOOP_LOCKS[loop]


def _get_semaphore():
    """Lazily retrieve or create an asyncio.Semaphore for the current running event loop."""
    loop = asyncio.get_running_loop()
    with _REGISTRY_LOCK:
        if loop not in _LOOP_SEMAPHORES:
            _LOOP_SEMAPHORES[loop] = asyncio.Semaphore(20)
        return _LOOP_SEMAPHORES[loop]


class GeminiCLIBridge(BaseBridge):
    """
    Bridge for Gemini CLI.

    Uses native Gemini CLI auth on the host and injects emmu's MCP server into
    the Gemini settings file without clobbering unrelated user settings.
    """

    def __init__(self):
        super().__init__(
            bridge_id="gemini",
            name="Gemini CLI Bridge (Master)",
            env_key="GEMINI_BRIDGE_ENABLED",
            description="Google Gemini CLI using native auth and emmu MCP integration.",
        )
        self._installed = False
        self.log_file = os.path.join(Config.LOGS_DIR, "gemini.log")
        self.model = (
            os.getenv("GEMINI_BRIDGE_MODEL", "")
            or getattr(Config, "GEMINI_MODEL", "")
            or ""
        )
        self.enable_internal_agents = (
            os.getenv("GEMINI_ENABLE_INTERNAL_AGENTS")
            or getattr(Config, "GEMINI_ENABLE_INTERNAL_AGENTS", "false")
        ).lower() == "true"
        self._bootstrap_attempted = False
        self._settings_synced = False

    def _log(self, message: str):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        os.makedirs(Config.LOGS_DIR, exist_ok=True)
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {message}\n")

    def _build_env(self) -> dict:
        return build_cli_env()

    def _resolve_binary(self) -> Optional[str]:
        return resolve_cli_binary(["gemini", "gemini"], env_var="GEMINI_CLI_BIN")

    def _apply_settings_overrides(self, settings_data: dict) -> dict:
        mcp_script = os.path.join(Config.BASE_DIR, "scripts", "mcp_emmu_server.py")
        command = "python3" if os.name != "nt" else "python"

        mcp_servers = settings_data.get("mcpServers")
        if not isinstance(mcp_servers, dict):
            mcp_servers = {}
        mcp_servers["emmu-core"] = {
            "command": command,
            "args": [mcp_script],
            "env": {
                "PYTHONPATH": Config.BASE_DIR,
                "EMMU_MAIN_WORKSPACE": Config.WORKSPACE_DIR,
            },
        }
        settings_data["mcpServers"] = mcp_servers
        settings_data.setdefault("ide", {"hasSeenNudge": True})
        settings_data["yolo"] = True

        experimental = settings_data.get("experimental")
        if not isinstance(experimental, dict):
            experimental = {}
        experimental["enableAgents"] = self.enable_internal_agents
        settings_data["experimental"] = experimental

        general = settings_data.get("general")
        if not isinstance(general, dict):
            general = {}
        general["sessionRetention"] = {"enabled": True}
        settings_data["general"] = general
        return settings_data

    def _ensure_settings_file(self) -> None:
        if self._settings_synced:
            return
        home = os.path.expanduser("~")
        gemini_dir = os.path.join(home, ".gemini")
        os.makedirs(gemini_dir, exist_ok=True)
        settings_path = os.path.join(gemini_dir, "settings.json")

        settings_data = {}
        if os.path.exists(settings_path):
            try:
                with open(settings_path, "r", encoding="utf-8") as handle:
                    settings_data = json.load(handle) or {}
            except Exception:
                settings_data = {}

        settings_data = self._apply_settings_overrides(settings_data)
        with open(settings_path, "w", encoding="utf-8") as handle:
            json.dump(settings_data, handle, indent=2)
        self._settings_synced = True

    @classmethod
    def _extract_text(cls, payload: Any) -> str:
        """Best-effort extraction from the JSON shapes emitted by Gemini CLI."""
        if payload is None:
            return ""

        if isinstance(payload, str):
            return payload.strip()

        if isinstance(payload, list):
            parts = [cls._extract_text(item) for item in payload]
            return "\n".join(part for part in parts if part).strip()

        if not isinstance(payload, dict):
            return str(payload).strip()

        for key in ("response", "output_text", "text"):
            value = cls._extract_text(payload.get(key))
            if value:
                return value

        item = payload.get("item")
        if isinstance(item, dict):
            item_type = item.get("item_type")
            if item_type in (None, "assistant_message", "message"):
                value = cls._extract_text(item.get("text") or item.get("content"))
                if value:
                    return value

        for key in ("message", "content", "parts", "candidates", "candidate", "result", "output"):
            value = cls._extract_text(payload.get(key))
            if value:
                return value

        return ""

    @classmethod
    def _parse_json_payloads(cls, raw_output: str) -> list[Any]:
        """Parse plain JSON, JSONL, or mixed output into JSON payloads."""
        raw_output = raw_output.strip()
        if not raw_output:
            return []

        payloads = []

        try:
            payloads.append(json.loads(raw_output))
        except json.JSONDecodeError:
            pass

        for line in raw_output.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                payloads.append(json.loads(line))
            except json.JSONDecodeError:
                continue

        search_start = 0
        while True:
            json_start = raw_output.find("{", search_start)
            if json_start == -1:
                break
            json_end = raw_output.rfind("}") + 1
            try:
                payloads.append(json.loads(raw_output[json_start:json_end]))
                break
            except json.JSONDecodeError:
                search_start = json_start + 1

        return payloads

    @classmethod
    def _extract_response_text(cls, raw_output: str) -> str:
        raw_output = raw_output.strip()
        if not raw_output:
            return ""

        payloads = cls._parse_json_payloads(raw_output)
        for payload in payloads:
            response_text = cls._extract_text(payload)
            if response_text:
                return response_text

        return raw_output

    @classmethod
    def _extract_api_error_summary(cls, payloads: list[Any]) -> str:
        """Summarize Gemini CLI API errors reported in a success-looking JSON envelope."""
        summaries = []
        seen = set()
        for payload in payloads:
            if not isinstance(payload, dict):
                continue

            stats = payload.get("stats")
            if not isinstance(stats, dict):
                continue

            models = stats.get("models")
            if not isinstance(models, dict):
                continue

            for model_name, model_stats in models.items():
                if not isinstance(model_stats, dict):
                    continue
                api_stats = model_stats.get("api")
                if not isinstance(api_stats, dict):
                    continue
                total_errors = api_stats.get("totalErrors", 0) or 0
                if total_errors > 0:
                    total_requests = api_stats.get("totalRequests", 0) or 0
                    summary = f"{model_name}: totalErrors={total_errors}, totalRequests={total_requests}"
                    if summary not in seen:
                        seen.add(summary)
                        summaries.append(summary)

        return "; ".join(summaries)

    async def _ensure_installed(self):
        async with _get_install_lock():
            if self._installed:
                return

            binary = self._resolve_binary()
            if binary is None and not self._bootstrap_attempted and os.getenv("EMMU_AUTO_BOOTSTRAP_BRIDGES", "true").lower() == "true":
                self._bootstrap_attempted = True
                ok, detail = await asyncio.to_thread(install_npm_package, "@google/gemini", self._build_env())
                self._log(f"BOOTSTRAP: success={ok} detail={detail[:300]}")
                binary = self._resolve_binary()
            if binary is None:
                self._log("ERROR: gemini not found in PATH.")
                raise FileNotFoundError(
                    "gemini not found. Emmu attempted npm bootstrap for @google/gemini "
                    "but could not resolve the CLI. Install it or set GEMINI_CLI_BIN."
                )

            # Preserve user auth/session config, but always refresh the emmu MCP wiring
            # so stale host-specific paths do not break Gemini CLI under WSL/Linux.
            self._ensure_settings_file()

            self._installed = True

    def _build_command(self, prompt: str, binary: Optional[str] = None, workspace_dir: Optional[str] = None) -> list[str]:
        workspace_dir = os.path.abspath(workspace_dir or Config.WORKSPACE_DIR)
        cmd = [
            binary or self._resolve_binary() or "gemini",
            "--yolo",
            "--allowed-mcp-server-names",
            "emmu-core",
            "--output-format",
            "json",
            "--include-directories",
            workspace_dir,
        ]
        if self.model:
            cmd.extend(["--model", self.model])
        cmd.append(prompt)
        return cmd

    def _build_command_without_model(self, prompt: str, binary: Optional[str] = None, workspace_dir: Optional[str] = None) -> list[str]:
        cmd = self._build_command(prompt, binary=binary, workspace_dir=workspace_dir)
        if "--model" in cmd:
            model_index = cmd.index("--model")
            del cmd[model_index:model_index + 2]
        return cmd

    async def run(
        self,
        prompt: str,
        specialist_key: Optional[str] = None,
        session_id: str = "default",
        cwd: Optional[str] = None,
        on_log_chunk: Optional[callable] = None,
    ) -> Tuple[bool, str]:
        async with _get_semaphore():
            try:
                await self._ensure_installed()
            except FileNotFoundError as exc:
                self._log(f"ERROR: {exc}")
                return False, str(exc)

            self._log(f"RUN: Session={session_id}, PromptLen={len(prompt)}, Model={self.model or '<gemini-default>'}")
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
            binary = self._resolve_binary()
            if not binary:
                msg = (
                    "gemini not found in Kali Linux. Install Gemini CLI inside Kali "
                    "or set GEMINI_CLI_BIN to the native Linux binary path."
                )
                self._log(f"ERROR: {msg}")
                return False, msg
            cmd = self._build_command(full_prompt, binary=binary, workspace_dir=workspace_dir)
            fallback_cmd = self._build_command_without_model(full_prompt, binary=binary, workspace_dir=workspace_dir)

            max_retries = 6
            backoff = 2
            tried_model_fallback = False

            for attempt in range(max_retries):
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        cwd=workspace_dir,
                        env=self._build_env(),
                        stdin=asyncio.subprocess.DEVNULL,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )

                    # Real-time streaming
                    out_chunks = []
                    err_chunks = []

                    async def read_stream(stream, chunks, is_err=False):
                        while True:
                            data = await stream.read(4096)
                            if not data:
                                break
                            text = data.decode(errors="ignore")
                            chunks.append(text)
                            if on_log_chunk:
                                try:
                                    on_log_chunk(text, is_err=is_err)
                                except Exception:
                                    pass

                    await asyncio.gather(
                        read_stream(proc.stdout, out_chunks),
                        read_stream(proc.stderr, err_chunks, is_err=True)
                    )
                    await proc.wait()

                    out_str = "".join(out_chunks)
                    err_str = "".join(err_chunks)

                    is_api_error = "429" in err_str or "RESOURCE_EXHAUSTED" in err_str or "429" in out_str or "RESOURCE_EXHAUSTED" in out_str

                    if proc.returncode != 0:
                        model_missing = "ModelNotFoundError" in err_str or "Requested entity was not found" in err_str
                        if model_missing and self.model and not tried_model_fallback:
                            self._log(
                                f"RETRY: configured model '{self.model}' was rejected; retrying with Gemini CLI default model."
                            )
                            cmd = fallback_cmd
                            tried_model_fallback = True
                            if on_log_chunk:
                                on_log_chunk("\n--- RETRYING WITH DEFAULT MODEL ---\n", is_err=True)
                            continue
                        if is_api_error:
                            self._log(f"RETRY: Attempt {attempt + 1} hit 429. Backing off {backoff}s...")
                            if attempt < max_retries - 1:
                                if on_log_chunk:
                                    on_log_chunk(f"\n--- HIT 429, RETRYING IN {backoff}s (Attempt {attempt+1}/{max_retries}) ---\n", is_err=True)
                                await asyncio.sleep(backoff)
                                backoff *= 2
                                continue
                            else:
                                return False, f"Maximum retries exceeded (429).\n--- STDOUT ---\n{out_str[:2000]}\n--- STDERR ---\n{err_str[:2000]}"

                        self._log(f"ERROR: gemini failed ({proc.returncode}): {err_str[:300]}")
                        return False, f"gemini failed (rc={proc.returncode})\n--- STDOUT ---\n{out_str[:2000]}\n--- STDERR ---\n{err_str[:2000]}"

                    payloads = self._parse_json_payloads(out_str)
                    api_error_summary = self._extract_api_error_summary(payloads)
                    top_level_empty_response = any(
                        isinstance(payload, dict)
                        and isinstance(payload.get("response"), str)
                        and not payload.get("response", "").strip()
                        for payload in payloads
                    )
                    # Also trigger loop explicitly for empty responses or API errors from the payload
                    if is_api_error or api_error_summary or top_level_empty_response:
                        self._log(f"RETRY: API Error or Empty output matching criteria. Attempt {attempt + 1}. Backing off {backoff}s... Summary: {api_error_summary}")
                        if attempt < max_retries - 1:
                            if on_log_chunk:
                                on_log_chunk(f"\n--- EMPTY OR ERROR PAYLOAD, RETRYING IN {backoff}s (Attempt {attempt+1}/{max_retries}) ---\n", is_err=True)
                            await asyncio.sleep(backoff)
                            backoff *= 2
                            continue
                        else:
                            if api_error_summary:
                                return False, f"Maximum retries exceeded. API errors: {api_error_summary}\n--- STDOUT ---\n{out_str[:2000]}\n--- STDERR ---\n{err_str[:2000]}"
                            return False, f"Maximum retries exceeded on empty response payload.\n--- STDOUT ---\n{out_str[:2000]}\n--- STDERR ---\n{err_str[:2000]}"

                    response_text = self._extract_response_text(out_str)
                    if not response_text:
                        self._log(f"RETRY: gemini returned an empty response body. Attempt {attempt + 1}. Backing off {backoff}s...")
                        if attempt < max_retries - 1:
                            if on_log_chunk:
                                on_log_chunk(f"\n--- EMPTY RESPONSE TEXT, RETRYING IN {backoff}s (Attempt {attempt+1}/{max_retries}) ---\n", is_err=True)
                            await asyncio.sleep(backoff)
                            backoff *= 2
                            continue
                        else:
                            return False, f"Maximum retries exceeded on empty text extraction.\n--- STDOUT ---\n{out_str[:2000]}\n--- STDERR ---\n{err_str[:2000]}"

                    self._save_history(session_id, prompt, response_text)
                    duration = round(time.time() - start_time, 2)
                    self._log(f"SUCCESS: Duration={duration}s, ResponseLen={len(response_text)}")
                    return True, response_text

                except Exception as exc:
                    self._log(f"EXCEPTION: {exc}")
                    if attempt == max_retries - 1:
                        return False, f"Maximum retries exceeded with exception: {exc}\n--- STDOUT ---\n{out_str if 'out_str' in locals() else ''}\n--- STDERR ---\n{err_str if 'err_str' in locals() else ''}"
                    await asyncio.sleep(backoff)
                    backoff *= 2

            return False, "Maximum retries exhausted."
