import argparse
import asyncio
import logging
import os
import sys
import threading
from typing import Optional

# ---------------------------------------
# Ensure project paths are in sys.path
# ---------------------------------------
base_dir = os.path.dirname(os.path.abspath(__file__))
cai_src = os.path.join(base_dir, "cai", "src")

if os.path.exists(cai_src):
    sys.path.insert(0, cai_src)

if base_dir not in sys.path:
    sys.path.insert(0, base_dir)

# ---------------------------------------
# Import config first and ensure dirs
# ---------------------------------------
from core.core.config import Config

Config.ensure_dirs()
LOGS_DIR = Config.LOGS_DIR

# ---------------------------------------
# Now safe to import rest of project
# ---------------------------------------
logger = logging.getLogger("emmu.run")


def configure_logging(console_level: str = "INFO", verbose_debug: bool = False) -> None:
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(logging.DEBUG if verbose_debug else logging.INFO)

    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(getattr(logging, console_level.upper(), logging.INFO))
    stream_handler.setFormatter(formatter)

    file_handler = logging.FileHandler(os.path.join(LOGS_DIR, "emmu.log"))
    file_handler.setLevel(logging.DEBUG if verbose_debug else logging.INFO)
    file_handler.setFormatter(formatter)

    root.addHandler(stream_handler)
    root.addHandler(file_handler)

    cai_logger = logging.getLogger("cai")
    cai_logger.handlers.clear()
    cai_handler = logging.FileHandler(os.path.join(LOGS_DIR, "cai.log"))
    cai_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    cai_logger.addHandler(cai_handler)
    cai_logger.setLevel(logging.DEBUG if verbose_debug else logging.INFO)
    cai_logger.propagate = False

    for noisy_logger_name in ("LiteLLM", "litellm", "openai", "httpx"):
        noisy_logger = logging.getLogger(noisy_logger_name)
        noisy_logger.setLevel(logging.DEBUG if verbose_debug else logging.WARNING)

    thoughts_logger = logging.getLogger("emmu.thoughts")
    thoughts_logger.handlers.clear()
    thoughts_handler = logging.FileHandler(os.path.join(LOGS_DIR, "thoughts.log"))
    thoughts_handler.setFormatter(logging.Formatter("%(asctime)s: %(message)s"))
    thoughts_logger.addHandler(thoughts_handler)
    thoughts_logger.setLevel(logging.INFO)
    thoughts_logger.propagate = False


def start_web_ui(port: int) -> None:
    try:
        from core.ui import run_ui

        logger.info("Starting Web Management UI on port %s...", port)
        run_ui(port=port)
    except Exception as exc:
        logger.error("Web UI failed to start: %s", exc)


def start_api_server(host: str, port: int) -> None:
    import uvicorn

    from core.app import app

    logger.info("Starting emmu Bridge Server on %s:%s...", host, port)
    uvicorn.run(app, host=host, port=port)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="emmu - Cyber AI Bridge",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Modes:\n"
            "  python run.py                     Start the interactive CLI chat (default)\n"
            "  python run.py --prompt \"hello\"    Send one prompt in CLI mode and exit\n"
            "  python run.py --server            Start only the emmu API server\n"
            "  python run.py --web               Start the API server and Web Management UI\n"
        ),
    )

    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--cli",
        action="store_true",
        help="Force interactive CLI chat mode. This is the default when no mode flags are provided.",
    )
    mode_group.add_argument(
        "--server",
        action="store_true",
        help="Launch only the emmu API server.",
    )
    mode_group.add_argument(
        "--web",
        action="store_true",
        help="Launch the emmu API server and the Web Management UI.",
    )

    parser.add_argument(
        "--prompt",
        type=str,
        help="Send a single prompt in CLI mode and exit.",
    )
    parser.add_argument(
        "--source",
        default="cli",
        help="Source label attached to CLI prompts. Default: cli",
    )
    parser.add_argument(
        "--allow-agent",
        dest="allowed_agent_ids",
        action="append",
        default=[],
        help="Restrict CLI execution to a specific internal agent id. Repeatable.",
    )
    parser.add_argument(
        "--allow-bridge",
        dest="allowed_bridge_ids",
        action="append",
        default=[],
        help="Restrict CLI execution to a specific bridge id. Repeatable.",
    )
    parser.add_argument(
        "--history-limit",
        type=int,
        default=12,
        help="Number of recent session messages to include as CLI conversation context. Default: 12",
    )
    parser.add_argument(
        "--bridge-first",
        action="store_true",
        help="In CLI mode, try bridges before internal tool-capable agents. Default CLI behavior prefers internal agents first.",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help=f"Host for server modes. Default: 0.0.0.0",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=Config.LISTEN_PORT,
        help=f"API port for server modes. Default: {Config.LISTEN_PORT}",
    )
    parser.add_argument(
        "--ui-port",
        type=int,
        default=5000,
        help="Web UI port when using --web. Default: 5000",
    )
    parser.add_argument(
        "--log-level",
        choices=["debug", "info", "warning", "error"],
        default=None,
        help="Console log level. Defaults to warning in CLI mode and info in server/web modes.",
    )
    parser.add_argument(
        "--verbose-debug",
        action="store_true",
        help="Enable verbose debug output for CAI, LiteLLM, and console logging.",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress the interactive CLI banner.",
    )
    return parser


def _normalize_list(values: Optional[list]) -> Optional[list]:
    cleaned = [str(value).strip() for value in (values or []) if str(value).strip()]
    return cleaned or None


def _resolve_mode(args: argparse.Namespace) -> str:
    if args.web:
        return "web"
    if args.server:
        return "server"
    return "cli"


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    mode = _resolve_mode(args)

    if args.prompt and mode != "cli":
        parser.error("--prompt can only be used in CLI mode.")
    if args.web and args.ui_port == args.port:
        parser.error("--web requires --ui-port to be different from --port.")
    if args.history_limit < 0:
        parser.error("--history-limit must be 0 or greater.")

    if args.verbose_debug:
        os.environ["CAI_DEBUG_LLM"] = "true"
        os.environ.setdefault("DEBUG_LEVEL", "debug")
        os.environ.setdefault("LITELLM_LOG", "DEBUG")
        os.environ.pop("CAI_COST_DISPLAYED", None)
    else:
        os.environ["CAI_DEBUG_LLM"] = "false"
        os.environ["DEBUG_LEVEL"] = "error"
        os.environ["LITELLM_LOG"] = "WARNING"
        os.environ["CAI_COST_DISPLAYED"] = "true"

    Config.reload_from_env()

    console_level = args.log_level or ("warning" if mode == "cli" else "info")
    configure_logging(console_level, verbose_debug=args.verbose_debug)

    if mode == "web":
        # Run API server in a background thread without installing signal handlers,
        # and run the Web UI in the main thread so signal handling works there.
        def _run_api_in_thread(host, port):
            try:
                # Use uvicorn Server programmatic API to disable signal handlers in thread
                import uvicorn

                config = uvicorn.Config("core.app:app", host=host, port=port, log_config=None, access_log=False)
                # Prevent uvicorn from installing signal handlers when running in a thread
                config.install_signal_handlers = False
                server = uvicorn.Server(config)
                server.run()
            except Exception as exc:
                logger.error("Background API server failed: %s", exc)

        api_thread = threading.Thread(target=_run_api_in_thread, args=(args.host, args.port), daemon=True)
        api_thread.start()

        # Run the Web UI in the main thread (may use signal module)
        start_web_ui(args.ui_port)
        return 0

    if mode == "server":
        start_api_server(args.host, args.port)
        return 0

    from core.cli import CliChatOptions, run_cli_chat

    options = CliChatOptions(
        prompt=args.prompt,
        source=args.source,
        allowed_agent_ids=_normalize_list(args.allowed_agent_ids),
        allowed_bridge_ids=_normalize_list(args.allowed_bridge_ids),
        history_limit=args.history_limit,
        show_banner=not args.no_banner,
        prefer_internal_agents=not args.bridge_first,
        persist_session=True,
        verbose_debug=args.verbose_debug,
        host=args.host,
        port=args.port,
        ui_port=args.ui_port,
    )
    return asyncio.run(run_cli_chat(options))


if __name__ == "__main__":
    raise SystemExit(main())
