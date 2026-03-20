import asyncio
import logging
import sys
import os
import inspect

# Add the project root to sys.path so we can import 'core'
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from core.core.config import Config
from mcp.server.fastmcp import FastMCP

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
    import inspect  # Move inspect import up
    
    try:
        import core.emmu.tools as t
    except Exception as e:
        logger.error(f"CRITICAL: Failed to import 'core.emmu.tools'. Error: {e}", exc_info=True)
        # We can't proceed if tools can't be imported.
        print("[DEBUG] Registered 0 tools due to import error.", file=sys.stderr)
        return

    added_count = 0
    
    logger.info(f"Inspecting module '{t.__name__}' for tools...")

    # Define the tool classes we want to register
    from cai.sdk.agents.tool import FunctionTool

    for name, obj in inspect.getmembers(t):
        # Tools are either decorated with @function_tool (FunctionTool instances)
        # or they are plain functions (which we might want to register too)
        is_cai_tool = isinstance(obj, FunctionTool)
        is_local_func = inspect.isfunction(obj) and getattr(obj, '__module__', '') == t.__name__

        if not (is_cai_tool or is_local_func):
            continue

        # Skip private/internal members
        if name.startswith('_'):
            continue

        try:
            # Pass the decorated object directly, as it contains metadata from @function_tool
            mcp.add_tool(obj)
            added_count += 1
            
            # Check if the original wrapped function was async
            unwrapped_func = getattr(obj, "func", obj)
            is_async = inspect.iscoroutinefunction(unwrapped_func)
            
            logger.info(f"Registered tool: {name} (async={is_async})")
        except Exception as e:
            logger.error(f"Failed to register {name}: {e}")

    logger.info(f"Successfully registered {added_count} tools dynamically.")
    print(f"[DEBUG] Registered {added_count} tools", file=sys.stderr)

# Run registration on module load
register_tools()
if __name__ == "__main__":
    logger.info("Starting EMMU MCP server on STDIO transport...")
    try:
        # FastMCP's run() method defaults to stdio and wraps exactly what is needed
        mcp.run()
    except Exception as e:
        logger.error(f"Error starting MCP server: {e}")
        print(f"Error starting MCP server: {e}", file=sys.stderr)
