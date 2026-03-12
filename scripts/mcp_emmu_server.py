import asyncio
import logging
import sys
import os
import inspect

# Add the project root to sys.path so we can import 'core'
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from mcp.server.fastmcp import FastMCP

# Setup logging to file (so we don't pollute stdout, which we need for MCP over stdio)
os.makedirs("emmu_logs", exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    filename="emmu_logs/emmu_mcp_server.log",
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

    for name, obj in inspect.getmembers(t):
        obj_module = getattr(obj, '__module__', 'N/A')
        logger.info(f"Checking: {name} | obj.__module__: {obj_module}")

        # This is the key fix: only register members that were *defined* in the tools module.
        # This prevents us from trying to register imported modules like 'os' or 'json'.
        if not obj_module == t.__name__:
            continue

        # The object is a decorated tool function. Ensure it's callable.
        if not callable(obj):
            logger.warning(f"Skipping {name}: not callable.")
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
