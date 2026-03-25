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
from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel.server import NotificationOptions
from mcp.server.stdio import stdio_server
import anyio

# Setup logging to file using absolute path from Config
log_dir = Config.LOGS_DIR
os.makedirs(log_dir, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    filename=os.path.join(log_dir, "emmu_mcp_server.log"),
)
logger = logging.getLogger("mcp-emmu-server")


# Create MCP server - We MUST use stdio for external AI integration!
# Dropping transport="tcp" to allow standard communication with Cursor/Windsurf/Claude
mcp = FastMCP(
    "emmu-core",
    description="MCP server for EMMU cybersecurity assistant. Provides tools dynamically from core module.",
    version="1.0.0"
)

def register_tools():
    try:
        import core.emmu.tools as t
    except Exception as e:
        logger.error(f"CRITICAL: Failed to import 'core.emmu.tools'. Error: {e}", exc_info=True)
        # We can't proceed if tools can't be imported.
        print("[DEBUG] Registered 0 tools due to import error.", file=sys.stderr)
        return

    added_count = 0
    
    logger.info(f"Inspecting module '{t.__name__}' for tools...")

    from cai.sdk.agents.tool import FunctionTool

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
            parameters.append(
                inspect.Parameter(
                    param_name,
                    kind=inspect.Parameter.KEYWORD_ONLY,
                    default=inspect.Parameter.empty if param_name in required else None,
                    annotation=_schema_type_to_annotation(param_schema),
                )
            )
        return inspect.Signature(parameters)

    def _wrap_cai_tool(tool: FunctionTool):
        async def _proxy(**kwargs):
            payload = json.dumps(kwargs)
            result = await tool.on_invoke_tool(None, payload)
            if isinstance(result, (dict, list)):
                return json.dumps(result, default=str)
            return result if isinstance(result, str) else str(result)

        _proxy.__name__ = tool.name
        _proxy.__doc__ = tool.description or f"Proxy for {tool.name}"
        _proxy.__signature__ = _build_signature(tool)
        return _proxy

    for name, obj in inspect.getmembers(t):
        is_cai_tool = isinstance(obj, FunctionTool)
        if not is_cai_tool:
            continue

        if name.startswith('_'):
            continue

        try:
            proxy = _wrap_cai_tool(obj)
            mcp.add_tool(proxy, name=obj.name, description=obj.description)
            added_count += 1
            logger.info(f"Registered tool: {obj.name}")
        except Exception as e:
            logger.error(f"Failed to register {name}: {e}", exc_info=True)

    logger.info(f"Successfully registered {added_count} tools dynamically.")
    print(f"[DEBUG] Registered {added_count} tools", file=sys.stderr)

# Run registration on module load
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
        logger.error(f"Error starting MCP server: {e}")
        print(f"Error starting MCP server: {e}", file=sys.stderr)
