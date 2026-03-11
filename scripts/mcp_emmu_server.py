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
    """
    Dynamically loads all tools designated as @function_tool from core.emmu.tools
    and adds them directly to the FastMCP server instance.
    """
    try:
        import core.emmu.tools as t
        
        added_count = 0
        
        # FastMCP can wrap standard async or sync functions perfectly!
        for name, obj in inspect.getmembers(t, inspect.isfunction):
            # Only add functions explicitly defined in tools.py to avoid wrapping imported functions like os.path.join
            if obj.__module__ == "core.emmu.tools":
                logger.info(f"Registering dynamic tool: {name}")
                mcp.add_tool(obj)
                added_count += 1
                
        logger.info(f"Successfully registered {added_count} tools dynamically.")
    except Exception as e:
        logger.error(f"Error importing EMMU tools: {e}")
        # Print to stderr to ensure we don't break JSON-RPC over stdout
        print(f"Error importing EMMU tools: {e}", file=sys.stderr)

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
