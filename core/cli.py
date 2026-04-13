import asyncio
import contextlib
import io
import json
import locale
import os
import re
import shlex
import signal
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

from rich.console import Console
from rich.panel import Panel
from rich.table import Table


@dataclass
class CliChatOptions:
    prompt: Optional[str] = None
    source: str = "cli"
    allowed_agent_ids: Optional[List[str]] = None
    allowed_bridge_ids: Optional[List[str]] = None
    history_limit: int = 12
    show_banner: bool = True
    prefer_internal_agents: bool = True
    persist_session: bool = True
    verbose_debug: bool = False
    host: str = "0.0.0.0"
    port: int = 8765
    ui_port: int = 5000


@dataclass
class PlanItem:
    text: str
    status: str = "pending"


@dataclass
class TodoItem:
    text: str
    status: str = "open"


@dataclass
class CliSessionState:
    history: List[dict] = field(default_factory=list)
    plan_items: List[PlanItem] = field(default_factory=list)
    todo_items: List[TodoItem] = field(default_factory=list)
    last_provider: Optional[str] = None
    session_path: Optional[str] = None
    source: str = "cli"
    history_limit: int = 12
    prefer_internal_agents: bool = True
    allowed_agent_ids: List[str] = field(default_factory=list)
    allowed_bridge_ids: List[str] = field(default_factory=list)
    host: str = "0.0.0.0"
    port: int = 8765
    ui_port: int = 5000


@dataclass(frozen=True)
class SlashCommandSpec:
    name: str
    aliases: Tuple[str, ...]
    summary: str
    usage: str
    handler: Callable[[CliSessionState, List[str]], Awaitable[Optional[bool]]]


_console = Console()


def _ensure_stdio_encoding() -> None:
    for stream_name in ("stdin", "stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except Exception:
                pass


def parse_slash_name(line: str) -> Optional[Tuple[str, str, int]]:
    """
    Port of Codex's slash-command first-line parser.

    Returns (name, rest_after_name, rest_offset) when `line` starts with a slash command.
    """
    if not line.startswith("/"):
        return None
    stripped = line[1:]
    name_end = len(stripped)
    for idx, char in enumerate(stripped):
        if char.isspace():
            name_end = idx
            break
    name = stripped[:name_end]
    if not name:
        return None
    rest_untrimmed = stripped[name_end:]
    rest = rest_untrimmed.lstrip()
    rest_start = name_end + (len(rest_untrimmed) - len(rest))
    rest_offset = rest_start + 1
    return name, rest, rest_offset


def _split_command_args(rest: str) -> List[str]:
    if not rest.strip():
        return []
    try:
        return shlex.split(rest, posix=os.name != "nt")
    except ValueError:
        return rest.split()


def _format_plan_items(plan_items: Optional[List[PlanItem]]) -> str:
    items = plan_items or []
    if not items:
        return ""
    rows = [f"{index}. [{item.status}] {item.text}" for index, item in enumerate(items, start=1)]
    return "Active Plan:\n" + "\n".join(rows)


def _format_todo_items(todo_items: Optional[List[TodoItem]]) -> str:
    items = todo_items or []
    if not items:
        return ""
    rows = [f"{index}. [{item.status}] {item.text}" for index, item in enumerate(items, start=1)]
    return "Tracked Todos:\n" + "\n".join(rows)


def build_chat_prompt(
    history: List[dict],
    user_text: str,
    history_limit: int = 12,
    source: str = "cli",
    plan_items: Optional[List[PlanItem]] = None,
    todo_items: Optional[List[TodoItem]] = None,
) -> str:
    recent_history = history[-history_limit:] if history_limit and history_limit > 0 else history
    sections = [
        "You are 'emmu', a helpful, collaborative assistant. Reply naturally and as a human.",
        "When the user asks you to manage emmu itself, use the available emmu tools instead of only describing what should be done.",
        f"Source: {source}",
    ]
    plan_block = _format_plan_items(plan_items)
    todo_block = _format_todo_items(todo_items)
    if plan_block:
        sections.append(plan_block)
    if todo_block:
        sections.append(todo_block)

    if not recent_history:
        sections.append(f"User Message: {user_text}")
        return "\n\n".join(sections)

    history_lines: List[str] = []
    for item in recent_history:
        role = "User" if str(item.get("role", "")).lower() == "user" else "emmu"
        text = str(item.get("text", "")).strip()
        if text:
            history_lines.append(f"{role}: {text}")

    if history_lines:
        sections.append("Use the prior turns as context to continue the conversation.")
        sections.append("Conversation History:\n" + "\n".join(history_lines))
    sections.append(f"User Message: {user_text}")
    return "\n\n".join(sections)


def _format_reply(provider: Optional[str], reply: str) -> None:
    provider_label = provider or "unknown-backend"
    body = str(reply or "").strip() or "[empty reply]"
    border = "green" if provider and provider.lower() != "error" else "yellow"
    _console.print(Panel(body, title=f"emmu [{provider_label}]", border_style=border))


def _format_history_table(history: List[dict]) -> Table:
    table = Table(title="Session History", header_style="bold cyan")
    table.add_column("#", style="cyan", width=4)
    table.add_column("Role", style="green", width=10)
    table.add_column("Text", style="white")
    for index, item in enumerate(history, start=1):
        role = "user" if str(item.get("role", "")).lower() == "user" else "emmu"
        text = str(item.get("text", "")).strip() or "[empty]"
        table.add_row(str(index), role, text)
    return table


def _format_plan_table(plan_items: List[PlanItem]) -> Table:
    table = Table(title="Session Plan", header_style="bold magenta")
    table.add_column("#", style="cyan", width=4)
    table.add_column("Status", style="yellow", width=12)
    table.add_column("Step", style="white")
    for index, item in enumerate(plan_items, start=1):
        table.add_row(str(index), item.status, item.text)
    return table


def _format_todo_table(todo_items: List[TodoItem]) -> Table:
    table = Table(title="Session Todos", header_style="bold green")
    table.add_column("#", style="cyan", width=4)
    table.add_column("Status", style="yellow", width=12)
    table.add_column("Todo", style="white")
    for index, item in enumerate(todo_items, start=1):
        table.add_row(str(index), item.status, item.text)
    return table


def _normalize_domain(value: str) -> str:
    domain = str(value or "").strip()
    domain = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", domain)
    domain = domain.split("/", 1)[0].strip().lower().rstrip(".")
    return domain


def _print_banner(options: CliChatOptions) -> None:
    lines = [
        "emmu interactive CLI",
        "Type /help for commands. Type /exit to quit.",
    ]
    if options.allowed_agent_ids:
        lines.append(f"Allowed agents: {', '.join(options.allowed_agent_ids)}")
    if options.allowed_bridge_ids:
        lines.append(f"Allowed bridges: {', '.join(options.allowed_bridge_ids)}")
    routing_mode = (
        "internal-agents first, then bridges"
        if options.prefer_internal_agents
        else "bridges first, then internal agents"
    )
    lines.append(f"Routing mode: {routing_mode}")
    _console.print(Panel("\n".join(lines), border_style="cyan", title="emmu"))


def _get_prompt_toolkit():
    try:
        from prompt_toolkit import prompt
        from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
        from prompt_toolkit.completion import WordCompleter
        from prompt_toolkit.history import FileHistory
        from prompt_toolkit.styles import Style

        return prompt, AutoSuggestFromHistory, WordCompleter, FileHistory, Style
    except Exception:
        return None


def _get_history_path() -> str:
    from core.core.config import Config

    os.makedirs(Config.LOGS_DIR, exist_ok=True)
    return os.path.join(Config.LOGS_DIR, "emmu_cli_history.txt")


def _get_session_state_path() -> str:
    from core.core.config import Config

    os.makedirs(Config.LOGS_DIR, exist_ok=True)
    return os.path.join(Config.LOGS_DIR, "emmu_cli_session.json")


def _get_web_runtime_path() -> str:
    from core.core.config import Config

    os.makedirs(Config.LOGS_DIR, exist_ok=True)
    return os.path.join(Config.LOGS_DIR, "emmu_web_runtime.json")


def _load_session_state(path: str) -> CliSessionState:
    if not os.path.exists(path):
        return CliSessionState(session_path=path)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        history = payload.get("history") or []
        plan_items = [PlanItem(**item) for item in (payload.get("plan_items") or []) if isinstance(item, dict)]
        todo_items = [TodoItem(**item) for item in (payload.get("todo_items") or []) if isinstance(item, dict)]
        last_provider = payload.get("last_provider")
        return CliSessionState(
            history=history if isinstance(history, list) else [],
            plan_items=plan_items,
            todo_items=todo_items,
            last_provider=str(last_provider) if last_provider else None,
            session_path=path,
            source=str(payload.get("source") or "cli"),
            history_limit=int(payload.get("history_limit") or 12),
            prefer_internal_agents=bool(payload.get("prefer_internal_agents", True)),
            allowed_agent_ids=[str(item) for item in (payload.get("allowed_agent_ids") or [])],
            allowed_bridge_ids=[str(item) for item in (payload.get("allowed_bridge_ids") or [])],
            host=str(payload.get("host") or "0.0.0.0"),
            port=int(payload.get("port") or 8765),
            ui_port=int(payload.get("ui_port") or 5000),
        )
    except Exception:
        return CliSessionState(session_path=path)


def _save_session_state(state: CliSessionState) -> None:
    if not state.session_path:
        return
    payload = {
        "history": state.history[-200:],
        "plan_items": [{"text": item.text, "status": item.status} for item in state.plan_items],
        "todo_items": [{"text": item.text, "status": item.status} for item in state.todo_items],
        "last_provider": state.last_provider,
        "source": state.source,
        "history_limit": state.history_limit,
        "prefer_internal_agents": state.prefer_internal_agents,
        "allowed_agent_ids": state.allowed_agent_ids,
        "allowed_bridge_ids": state.allowed_bridge_ids,
        "host": state.host,
        "port": state.port,
        "ui_port": state.ui_port,
    }
    with open(state.session_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def _load_web_runtime() -> dict:
    path = _get_web_runtime_path()
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def _save_web_runtime(payload: dict) -> None:
    with open(_get_web_runtime_path(), "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _stop_pid(pid: int) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return
    os.kill(pid, signal.SIGTERM)


def _start_web_process(options: CliChatOptions) -> dict:
    from core.core.config import Config

    runtime = _load_web_runtime()
    active_pid = int(runtime.get("pid") or 0)
    if active_pid and _is_pid_running(active_pid):
        runtime["running"] = True
        runtime["already_running"] = True
        return runtime

    stdout_log = os.path.join(Config.LOGS_DIR, "emmu_web_stdout.log")
    stderr_log = os.path.join(Config.LOGS_DIR, "emmu_web_stderr.log")
    command = [
        sys.executable,
        os.path.join(Config.BASE_DIR, "run.py"),
        "--web",
        "--host",
        options.host,
        "--port",
        str(options.port),
        "--ui-port",
        str(options.ui_port),
    ]

    stdout_handle = open(stdout_log, "a", encoding="utf-8")
    stderr_handle = open(stderr_log, "a", encoding="utf-8")
    try:
        popen_kwargs = {
            "cwd": Config.BASE_DIR,
            "stdin": subprocess.DEVNULL,
            "stdout": stdout_handle,
            "stderr": stderr_handle,
            "close_fds": os.name != "nt",
            "env": os.environ.copy(),
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        process = subprocess.Popen(command, **popen_kwargs)
    finally:
        stdout_handle.close()
        stderr_handle.close()
    runtime = {
        "pid": process.pid,
        "host": options.host,
        "port": options.port,
        "ui_port": options.ui_port,
        "stdout_log": stdout_log,
        "stderr_log": stderr_log,
        "command": command,
        "running": True,
        "already_running": False,
    }
    _save_web_runtime(runtime)
    return runtime


async def _invoke_function_tool(tool, **kwargs) -> str:
    result = await tool.on_invoke_tool(None, json.dumps(kwargs))
    if result is None:
        return ""
    return str(result)


def _build_prompt_completer(commands: Dict[str, SlashCommandSpec]):
    toolkit = _get_prompt_toolkit()
    if not toolkit:
        return None
    _, _, WordCompleter, _, _ = toolkit
    vocabulary = sorted(
        {
            f"/{spec.name}"
            for spec in commands.values()
        }
        | {
            alias
            for spec in commands.values()
            for alias in spec.aliases
        }
    )
    return WordCompleter(vocabulary, ignore_case=True, sentence=True)


def _read_user_input_sync(commands: Dict[str, SlashCommandSpec]) -> str:
    toolkit = _get_prompt_toolkit()
    if toolkit and sys.stdin.isatty() and sys.stdout.isatty():
        prompt, AutoSuggestFromHistory, _, FileHistory, Style = toolkit
        completer = _build_prompt_completer(commands)
        style = Style.from_dict(
            {
                "prompt": "bold cyan",
                "completion-menu": "bg:#1f2937 #e5e7eb",
                "completion-menu.completion.current": "bg:#0f766e #ffffff",
            }
        )
        return prompt(
            [("class:prompt", "emmu> ")],
            history=FileHistory(_get_history_path()),
            auto_suggest=AutoSuggestFromHistory(),
            completer=completer,
            style=style,
            complete_while_typing=True,
        )

    sys.stdout.write("emmu> ")
    sys.stdout.flush()
    raw = sys.stdin.buffer.readline()
    if raw == b"":
        raise EOFError
    encoding = locale.getpreferredencoding(False) or "utf-8"
    return raw.decode(encoding, errors="replace").rstrip("\r\n")


def _resolve_command(name: str, commands: Dict[str, SlashCommandSpec]) -> Optional[SlashCommandSpec]:
    normalized = name.strip().lower()
    for spec in commands.values():
        if spec.name == normalized or normalized in {alias.lstrip("/").lower() for alias in spec.aliases}:
            return spec
    return None


def _show_status() -> None:
    from core.core.manager import EMMU_MANAGER

    agents = EMMU_MANAGER.get_active_agent_names()
    bridges = EMMU_MANAGER.get_active_bridge_names()
    mcp = EMMU_MANAGER.get_mcp_status_snapshot()

    table = Table(title="Runtime Status", header_style="bold cyan")
    table.add_column("Area", style="cyan", width=20)
    table.add_column("Value", style="white")
    table.add_row("Internal agents", ", ".join(agents) if agents else "none")
    table.add_row("Bridge backends", ", ".join(bridges) if bridges else "none")
    table.add_row(
        "MCP configured",
        ", ".join(mcp["configured_servers"]) if mcp["configured_servers"] else "none",
    )
    table.add_row(
        "MCP connected",
        ", ".join(mcp["connected_servers"]) if mcp["connected_servers"] else "none",
    )
    table.add_row("MCP loading", "yes" if mcp["loading"] else "no")
    if mcp["config_path"]:
        table.add_row("MCP config path", mcp["config_path"])
    if mcp["status_by_server"]:
        status_lines = "\n".join(f"{name}: {status}" for name, status in sorted(mcp["status_by_server"].items()))
        table.add_row("MCP states", status_lines)
    elif mcp["load_error"]:
        table.add_row("MCP note", mcp["load_error"])
    bridge_mode = "available" if mcp["bridge_stdio_server_available"] else "missing"
    table.add_row("Bridge MCP server", f"{bridge_mode} ({mcp['bridge_stdio_server_path']})")
    table.add_row("Bridge MCP mode", "on-demand stdio server per bridge invocation")
    _console.print(table)


async def _cmd_help(_state: CliSessionState, args: List[str]) -> bool:
    commands = _build_commands()
    if args:
        spec = _resolve_command(args[0].lstrip("/"), commands)
        if spec:
            _console.print(
                Panel(
                    f"{spec.summary}\n\nUsage: {spec.usage}",
                    title=f"/{spec.name}",
                    border_style="cyan",
                )
            )
            return True

    table = Table(title="emmu CLI Commands", header_style="bold cyan")
    table.add_column("Command", style="cyan", width=18)
    table.add_column("Aliases", style="green", width=16)
    table.add_column("Description", style="white")
    seen = set()
    for spec in commands.values():
        if spec.name in seen:
            continue
        seen.add(spec.name)
        aliases = ", ".join(spec.aliases) if spec.aliases else "none"
        table.add_row(f"/{spec.name}", aliases, spec.summary)
    _console.print(table)
    _console.print(
        Panel(
            "Note: the CLI prefers internal agents by default. Use /model to check routing state and /help model for details on how to change it.",
            border_style="magenta",
            title="Emmu",
        )
    )
    return True


async def _cmd_status(_state: CliSessionState, _args: List[str]) -> bool:
    _show_status()
    return True


async def _cmd_mcp(_state: CliSessionState, _args: List[str]) -> bool:
    _show_status()
    return True


async def _cmd_agents(_state: CliSessionState, _args: List[str]) -> bool:
    from core.core.manager import EMMU_MANAGER

    agents = EMMU_MANAGER.get_active_agent_names()
    if not agents:
        _console.print(Panel("No internal agents are active.", border_style="yellow"))
        return True
    table = Table(title="Internal Agents", header_style="bold cyan")
    table.add_column("#", style="cyan", width=4)
    table.add_column("Agent", style="white")
    for index, name in enumerate(agents, start=1):
        table.add_row(str(index), name)
    _console.print(table)
    return True


async def _cmd_bridges(_state: CliSessionState, _args: List[str]) -> bool:
    from core.core.manager import EMMU_MANAGER

    bridges = EMMU_MANAGER.get_active_bridge_names()
    if not bridges:
        _console.print(Panel("No bridge backends are active.", border_style="yellow"))
        return True
    table = Table(title="Bridge Backends", header_style="bold cyan")
    table.add_column("#", style="cyan", width=4)
    table.add_column("Bridge", style="white")
    for index, name in enumerate(bridges, start=1):
        table.add_row(str(index), name)
    _console.print(table)
    return True


async def _cmd_web(state: CliSessionState, args: List[str]) -> bool:
    action = args[0].lower() if args else "start"
    options = CliChatOptions(host=state.host, port=state.port, ui_port=state.ui_port)

    if action == "start":
        runtime = _start_web_process(options)
        status = "already running" if runtime.get("already_running") else "starting"
        body = (
            f"Web stack {status}.\n"
            f"PID: {runtime.get('pid')}\n"
            f"API: http://{runtime.get('host')}:{runtime.get('port')}\n"
            f"UI:  http://{runtime.get('host')}:{runtime.get('ui_port')}\n"
            f"stdout: {runtime.get('stdout_log')}\n"
            f"stderr: {runtime.get('stderr_log')}"
        )
        _console.print(Panel(body, title="/web start", border_style="green"))
        return True

    if action == "status":
        runtime = _load_web_runtime()
        pid = int(runtime.get("pid") or 0)
        running = _is_pid_running(pid)
        if not runtime:
            _console.print(Panel("Web stack is not running.", title="/web status", border_style="yellow"))
            return True
        body = (
            f"Status: {'running' if running else 'stopped'}\n"
            f"PID: {pid or 'unknown'}\n"
            f"API: http://{runtime.get('host', options.host)}:{runtime.get('port', options.port)}\n"
            f"UI:  http://{runtime.get('host', options.host)}:{runtime.get('ui_port', options.ui_port)}"
        )
        _console.print(Panel(body, title="/web status", border_style="cyan"))
        return True

    if action == "stop":
        runtime = _load_web_runtime()
        pid = int(runtime.get("pid") or 0)
        if not pid or not _is_pid_running(pid):
            _console.print(Panel("Web stack is not running.", title="/web stop", border_style="yellow"))
            return True
        try:
            _stop_pid(pid)
        except Exception as exc:
            _console.print(Panel(f"Failed to stop PID {pid}: {exc}", title="/web stop", border_style="red"))
            return True
        runtime["running"] = False
        _save_web_runtime(runtime)
        _console.print(Panel(f"Stopped web stack PID {pid}.", title="/web stop", border_style="green"))
        return True

    _console.print(Panel("Usage: /web [start|status|stop]", border_style="yellow"))
    return True


async def _cmd_model(state: CliSessionState, _args: List[str]) -> bool:
    routing_mode = "internal-agents first" if state.prefer_internal_agents else "bridges first"
    table = Table(title="CLI Routing State", header_style="bold cyan")
    table.add_column("Setting", style="cyan", width=20)
    table.add_column("Value", style="white")
    table.add_row("Source", state.source)
    table.add_row("History limit", str(state.history_limit))
    table.add_row("Routing mode", routing_mode)
    table.add_row("Allowed agents", ", ".join(state.allowed_agent_ids) if state.allowed_agent_ids else "all active")
    table.add_row("Allowed bridges", ", ".join(state.allowed_bridge_ids) if state.allowed_bridge_ids else "all active")
    table.add_row("Last provider", state.last_provider or "none yet")
    _console.print(table)
    return True


async def _cmd_history(state: CliSessionState, _args: List[str]) -> bool:
    if not state.history:
        _console.print(Panel("No session history.", border_style="yellow"))
        return True
    _console.print(_format_history_table(state.history))
    return True


async def _cmd_clear(state: CliSessionState, args: List[str]) -> bool:
    target = (args[0].lower() if args else "history")
    if target == "history":
        state.history.clear()
        _console.print(Panel("Session history cleared.", border_style="green"))
        return True
    if target == "plan":
        state.plan_items.clear()
        _console.print(Panel("Session plan cleared.", border_style="green"))
        return True
    if target in {"todo", "todos"}:
        state.todo_items.clear()
        _console.print(Panel("Session todos cleared.", border_style="green"))
        return True
    if target == "all":
        state.history.clear()
        state.plan_items.clear()
        state.todo_items.clear()
        state.last_provider = None
        _console.print(Panel("Session state cleared.", border_style="green"))
        return True
    _console.print(Panel("Usage: /clear [history|plan|todos|all]", border_style="yellow"))
    return True


async def _cmd_scan(_state: CliSessionState, args: List[str]) -> bool:
    from core.emmu.tools import start_target_scan

    if not args:
        _console.print(Panel("Usage: /scan example.com", border_style="yellow"))
        return True
    domain = _normalize_domain(args[0])
    if not domain:
        _console.print(Panel("Usage: /scan example.com", border_style="yellow"))
        return True
    result = await _invoke_function_tool(start_target_scan, domain=domain)
    _console.print(Panel(result or "Target scan started.", title="/scan", border_style="green"))
    return True


async def _cmd_targets(_state: CliSessionState, _args: List[str]) -> bool:
    from core.emmu.tools import get_active_targets

    result = await _invoke_function_tool(get_active_targets)
    _console.print(Panel(result or "No active targets.", title="/targets", border_style="cyan"))
    return True


async def _cmd_plan(state: CliSessionState, args: List[str]) -> bool:
    action = args[0].lower() if args else "show"
    if action == "show":
        if not state.plan_items:
            _console.print(Panel("No plan items tracked.", border_style="yellow"))
        else:
            _console.print(_format_plan_table(state.plan_items))
        return True
    if action == "add":
        text = " ".join(args[1:]).strip()
        if not text:
            _console.print(Panel("Usage: /plan add <step>", border_style="yellow"))
            return True
        state.plan_items.append(PlanItem(text=text))
        _console.print(Panel(f"Added plan step {len(state.plan_items)}.", border_style="green"))
        return True
    if action in {"doing", "done", "pending"}:
        if len(args) < 2 or not args[1].isdigit():
            _console.print(Panel(f"Usage: /plan {action} <index>", border_style="yellow"))
            return True
        index = int(args[1]) - 1
        if index < 0 or index >= len(state.plan_items):
            _console.print(Panel("Plan item index out of range.", border_style="red"))
            return True
        state.plan_items[index].status = "in_progress" if action == "doing" else action
        _console.print(Panel(f"Updated plan step {index + 1} to {state.plan_items[index].status}.", border_style="green"))
        return True
    if action == "clear":
        state.plan_items.clear()
        _console.print(Panel("Plan cleared.", border_style="green"))
        return True
    _console.print(Panel("Usage: /plan [show|add|doing|done|pending|clear]", border_style="yellow"))
    return True


async def _cmd_todo(state: CliSessionState, args: List[str]) -> bool:
    action = args[0].lower() if args else "list"
    if action in {"list", "show"}:
        if not state.todo_items:
            _console.print(Panel("No todos tracked.", border_style="yellow"))
        else:
            _console.print(_format_todo_table(state.todo_items))
        return True
    if action == "add":
        text = " ".join(args[1:]).strip()
        if not text:
            _console.print(Panel("Usage: /todo add <item>", border_style="yellow"))
            return True
        state.todo_items.append(TodoItem(text=text))
        _console.print(Panel(f"Added todo {len(state.todo_items)}.", border_style="green"))
        return True
    if action in {"done", "open", "blocked"}:
        if len(args) < 2 or not args[1].isdigit():
            _console.print(Panel(f"Usage: /todo {action} <index>", border_style="yellow"))
            return True
        index = int(args[1]) - 1
        if index < 0 or index >= len(state.todo_items):
            _console.print(Panel("Todo index out of range.", border_style="red"))
            return True
        state.todo_items[index].status = action
        _console.print(Panel(f"Updated todo {index + 1} to {action}.", border_style="green"))
        return True
    if action == "clear":
        state.todo_items.clear()
        _console.print(Panel("Todos cleared.", border_style="green"))
        return True
    _console.print(Panel("Usage: /todo [list|add|done|open|blocked|clear]", border_style="yellow"))
    return True


async def _cmd_exit(_state: CliSessionState, _args: List[str]) -> bool:
    return False


def _build_commands() -> Dict[str, SlashCommandSpec]:
    specs = [
        SlashCommandSpec("help", ("/h", "/?"), "Show command help.", "/help [command]", _cmd_help),
        SlashCommandSpec("status", tuple(), "Show agents, bridges, and MCP state.", "/status", _cmd_status),
        SlashCommandSpec("mcp", tuple(), "Show MCP diagnostics.", "/mcp", _cmd_mcp),
        SlashCommandSpec("agents", tuple(), "List active internal agents.", "/agents", _cmd_agents),
        SlashCommandSpec("bridges", tuple(), "List active bridges.", "/bridges", _cmd_bridges),
        SlashCommandSpec("web", tuple(), "Launch or manage the emmu web stack.", "/web [start|status|stop]", _cmd_web),
        SlashCommandSpec("model", tuple(), "Show CLI routing and provider state.", "/model", _cmd_model),
        SlashCommandSpec("history", tuple(), "Show current session history.", "/history", _cmd_history),
        SlashCommandSpec("clear", tuple(), "Clear local CLI state.", "/clear [history|plan|todos|all]", _cmd_clear),
        SlashCommandSpec("scan", ("/target-add",), "Add/reset a web target and start a scan.", "/scan example.com", _cmd_scan),
        SlashCommandSpec("targets", tuple(), "List active web targets.", "/targets", _cmd_targets),
        SlashCommandSpec("plan", tuple(), "Track a local session plan.", "/plan [show|add|doing|done|pending|clear]", _cmd_plan),
        SlashCommandSpec("todo", ("/todos",), "Track local session todos.", "/todo [list|add|done|open|blocked|clear]", _cmd_todo),
        SlashCommandSpec("exit", ("/quit", "/q"), "Exit the CLI.", "/exit", _cmd_exit),
    ]
    return {spec.name: spec for spec in specs}


async def _dispatch_command(text: str, state: CliSessionState) -> Optional[bool]:
    parsed = parse_slash_name(text)
    if not parsed:
        return None
    name, rest, _ = parsed
    commands = _build_commands()
    spec = _resolve_command(name, commands)
    if not spec:
        _console.print(Panel(f"Unknown command: /{name}", border_style="red"))
        return True
    return await spec.handler(state, _split_command_args(rest))


async def _run_turn(user_text: str, state: CliSessionState, options: CliChatOptions) -> None:
    from core.core.orchestrator import run_prompt_with_fallback

    prompt = build_chat_prompt(
        state.history,
        user_text,
        history_limit=options.history_limit,
        source=options.source,
        plan_items=state.plan_items,
        todo_items=state.todo_items,
    )
    if options.verbose_debug:
        ok, reply, provider = await run_prompt_with_fallback(
            prompt,
            user_text,
            allowed_agent_ids=options.allowed_agent_ids,
            allowed_bridge_ids=options.allowed_bridge_ids,
            prefer_internal_agents=options.prefer_internal_agents,
        )
    else:
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            ok, reply, provider = await run_prompt_with_fallback(
                prompt,
                user_text,
                allowed_agent_ids=options.allowed_agent_ids,
                allowed_bridge_ids=options.allowed_bridge_ids,
                prefer_internal_agents=options.prefer_internal_agents,
            )
    state.history.append({"role": "user", "text": user_text})
    state.history.append({"role": "assistant", "text": reply})
    state.last_provider = provider
    if not ok:
        provider = provider or "error"
    _format_reply(provider, reply)


async def run_cli_chat(options: CliChatOptions) -> int:
    from core.core.manager import EMMU_MANAGER

    _ensure_stdio_encoding()
    if options.verbose_debug:
        await EMMU_MANAGER.initialize()
    else:
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            await EMMU_MANAGER.initialize()
    session_path = _get_session_state_path() if options.persist_session else None
    state = _load_session_state(session_path) if session_path else CliSessionState()
    state.source = options.source
    state.history_limit = options.history_limit
    state.prefer_internal_agents = options.prefer_internal_agents
    state.allowed_agent_ids = list(options.allowed_agent_ids or [])
    state.allowed_bridge_ids = list(options.allowed_bridge_ids or [])
    state.host = options.host
    state.port = options.port
    state.ui_port = options.ui_port
    commands = _build_commands()
    try:
        if options.show_banner:
            _print_banner(options)

        if options.prompt:
            await _run_turn(options.prompt, state, options)
            return 0

        while True:
            try:
                raw = await asyncio.to_thread(_read_user_input_sync, commands)
            except EOFError:
                print("")
                break
            except KeyboardInterrupt:
                print("\nInterrupted. Type /exit to quit.\n")
                continue

            text = raw.strip()
            if not text:
                continue

            if text.startswith("/"):
                command_result = await _dispatch_command(text, state)
                if command_result is False:
                    _save_session_state(state)
                    break
                if command_result is True:
                    _save_session_state(state)
                    continue

            try:
                await _run_turn(text, state, options)
                _save_session_state(state)
            except KeyboardInterrupt:
                print("\nRequest interrupted.\n")
            except Exception as exc:
                _console.print(Panel(str(exc), title="emmu [error]", border_style="red"))
        return 0
    finally:
        _save_session_state(state)
        await EMMU_MANAGER.shutdown()
