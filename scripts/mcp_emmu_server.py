import asyncio
import logging
import sys
import os
import inspect
import json
from typing import Any

# Add the project root to sys.path so we can import 'core'
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(project_root)
os.environ.setdefault("EMMU_MAIN_WORKSPACE", os.path.join(project_root, "workspace"))
os.environ.setdefault("EMMU_MCP_MODE", "true")
os.environ.setdefault("EMMU_DISABLE_SKILLS_WATCHER", "true")
os.environ.setdefault("EMMU_LAZY_SKILLS_INIT", "true")
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from core.core.config import Config
from fastmcp import FastMCP
from fastmcp.tools.tool import Tool          # ← needed for Tool.from_function()
from mcp.server.lowlevel.server import NotificationOptions
from mcp.server.stdio import stdio_server
import anyio

# Setup logging
log_dir = Config.LOGS_DIR
os.makedirs(log_dir, exist_ok=True)
logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    filename=os.path.join(log_dir, "emmu_mcp_server.log"),
)
logger = logging.getLogger("mcp-emmu-server")

_stderr_handler = logging.StreamHandler(sys.stderr)
_stderr_handler.setLevel(logging.WARNING)
_stderr_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
logger.addHandler(_stderr_handler)

mcp = FastMCP(
    "emmu-core",
    instructions="MCP server for EMMU cybersecurity assistant. Provides tools dynamically from core module.",
)


def register_tools():
    try:
        import core.emmu.tools as t
    except Exception as e:
        msg = f"CRITICAL: Failed to import 'core.emmu.tools': {e}"
        logger.error(msg, exc_info=True)
        print(f"[DEBUG] {msg}", file=sys.stderr)
        return

    try:
        from cai.sdk.agents.tool import FunctionTool
    except Exception as e:
        msg = f"CRITICAL: Failed to import 'cai.sdk.agents.tool.FunctionTool': {e}"
        logger.error(msg, exc_info=True)
        print(f"[DEBUG] {msg}", file=sys.stderr)
        return

    added_count = 0
    skipped = []
    logger.info(f"Inspecting module '{t.__name__}' for FunctionTool instances...")

    def _schema_type_to_annotation(schema: dict[str, Any]) -> Any:
        schema_type = schema.get("type")
        if schema_type == "integer":
            return int
        if schema_type == "number":
            return float
        if schema_type == "boolean":
            return bool
        if schema_type == "array":
            return list
        if schema_type == "object":
            return dict
        return str

    def _build_signature(tool: FunctionTool) -> inspect.Signature:
        schema = tool.params_json_schema or {}
        properties = schema.get("properties") or {}
        required = set(schema.get("required") or [])
        parameters = []
        for param_name, param_schema in properties.items():
            annotation = _schema_type_to_annotation(param_schema)
            if param_name not in required:
                annotation = annotation | None
            parameters.append(
                inspect.Parameter(
                    param_name,
                    kind=inspect.Parameter.KEYWORD_ONLY,
                    default=(
                        inspect.Parameter.empty if param_name in required else None
                    ),
                    annotation=annotation,
                )
            )
        return inspect.Signature(parameters)

    def _build_annotations(signature: inspect.Signature) -> dict[str, Any]:
        annotations: dict[str, Any] = {}
        for param_name, param in signature.parameters.items():
            annotations[param_name] = (
                str if param.annotation is inspect.Parameter.empty else param.annotation
            )
        annotations["return"] = str
        return annotations

    def _wrap_cai_tool(cai_tool: FunctionTool):
        signature = _build_signature(cai_tool)

        async def _proxy(**kwargs):
            payload = json.dumps(kwargs)
            result = await cai_tool.on_invoke_tool(None, payload)
            if isinstance(result, (dict, list)):
                return json.dumps(result, default=str)
            return result if isinstance(result, str) else str(result)

        _proxy.__name__ = cai_tool.name
        _proxy.__doc__ = cai_tool.description or f"Proxy for {cai_tool.name}"
        _proxy.__module__ = __name__
        _proxy.__signature__ = signature
        _proxy.__annotations__ = _build_annotations(signature)
        return _proxy

    all_members = inspect.getmembers(t)
    print(
        f"[DEBUG] core.emmu.tools has {len(all_members)} members; scanning for FunctionTool...",
        file=sys.stderr,
    )

    for name, obj in all_members:
        if name.startswith("_"):
            continue
        if not isinstance(obj, FunctionTool):
            continue

        try:
            proxy = _wrap_cai_tool(obj)
            # FastMCP 2.x: add_tool() requires a Tool object, not a raw function.
            # Tool.from_function() is the correct factory — it wraps the callable
            # and reads name + description from __name__ / __doc__.
            fastmcp_tool = Tool.from_function(
                proxy,
                name=obj.name,
                description=obj.description or f"Proxy for {obj.name}",
            )
            mcp.add_tool(fastmcp_tool)
            added_count += 1
            logger.info(f"Registered tool: {obj.name}")
        except Exception as e:
            skipped.append(name)
            logger.error(f"Failed to register '{name}': {e}", exc_info=True)
            print(f"[DEBUG] Failed to register '{name}': {e}", file=sys.stderr)

    logger.info(f"Successfully registered {added_count} tools ({len(skipped)} skipped).")
    print(
        f"[DEBUG] Registered {added_count} tools, skipped: {skipped or 'none'}",
        file=sys.stderr,
    )


register_tools()


async def _run_stdio_with_capabilities():
    async with stdio_server() as (read_stream, write_stream):
        init_options = mcp._mcp_server.create_initialization_options(
            notification_options=NotificationOptions(
                prompts_changed=True,
                resources_changed=True,
                tools_changed=True,
            )
        )
        await mcp._mcp_server.run(read_stream, write_stream, init_options)


if __name__ == "__main__":
    logger.info("Starting EMMU MCP server on STDIO transport...")
    try:
        anyio.run(_run_stdio_with_capabilities)
    except Exception as e:
        logger.error(f"Error starting MCP server: {e}", exc_info=True)
        print(f"Error starting MCP server: {e}", file=sys.stderr)
