
import asyncio
import logging
import sys
import os
from mcp.server.fastmcp import FastMCP

# Setup logging to file (so we don't pollute stdout)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    filename="emmu_logs/emmu_mcp_server.log",
)
logger = logging.getLogger("mcp-emmu-server")

# Import tools lazily
def get_tools():
    try:
        import core.emmu.tools as t
        return t
    except ImportError as e:
        logger.error(f"Error importing EMMU tools: {e}")
        print(f"Error importing EMMU tools: {e}", file=sys.stderr)
        return None

# Create MCP server
mcp = FastMCP(
    "emmu-core",
    description="MCP server for EMMU cybersecurity assistant. Provides tools for skill search, notifications, achievement tracking, mission management, and Bug Bounty target handling.",
    version="1.0.0",
    transport="tcp",
    port=5222
)

# Register EMMU tools to MCP
@mcp.tool()
async def search_skills(query: str) -> str:
    """Search internal cybersecurity skill documents and playbooks."""
    t = get_tools()
    return t.search_skills_knowledge(query) if t else "Error: Tools not loaded"

@mcp.tool()
async def notify(message: str, severity: str = "info") -> str:
    """Send a proactive notification or ping to the user."""
    t = get_tools()
    return await t.notify_user(message, severity) if t else "Error: Tools not loaded"

@mcp.tool()
def add_achievement(category: str, title: str, description: str) -> str:
    """Record a major accomplishment to the propaganda wall."""
    t = get_tools()
    return t.record_achievement(category, title, description) if t else "Error: Tools not loaded"

@mcp.tool()
def add_writeup(title: str, subtitle: str, content: str, image_url: str) -> str:
    """Author a professional technical writeup or tactical summary."""
    t = get_tools()
    return t.record_writeup(title, subtitle, content, image_url) if t else "Error: Tools not loaded"

@mcp.tool()
def init_workspace(mission_name: str) -> str:
    """Initialize a structured workspace for a new mission."""
    t = get_tools()
    return t.init_mission_workspace(mission_name) if t else "Error: Tools not loaded"

@mcp.tool()
def list_active_web_targets() -> str:
    """Retrieve a summary of all active Web Bug Bounty targets."""
    t = get_tools()
    return t.get_active_targets() if t else "Error: Tools not loaded"

@mcp.tool()
def list_mobile_targets() -> str:
    """Retrieve a summary of all active Mobile Pentesting targets."""
    t = get_tools()
    return t.get_mobile_targets() if t else "Error: Tools not loaded"

@mcp.tool()
def scan_web_target(domain: str) -> str:
    """Add a new Web target and start a full automated scan."""
    t = get_tools()
    return t.start_target_scan(domain) if t else "Error: Tools not loaded"

@mcp.tool()
def scan_mobile_target(package_name: str, apk_path: str = None) -> str:
    """Start a Mobile Pentesting pipeline for an Android app."""
    t = get_tools()
    return t.start_mobile_scan(package_name, apk_path) if t else "Error: Tools not loaded"

@mcp.tool()
def get_target_info(target_id: str) -> str:
    """Retrieve detailed findings for a specific Bug Bounty target."""
    t = get_tools()
    return t.get_target_details(target_id) if t else "Error: Tools not loaded"

@mcp.tool()
def read_attachment(file_path: str) -> str:
    """Read the contents of a file from the EMMU workspace or attachments folder."""
    try:
        if ".." in file_path: return "Error: Path traversal detected."
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception as e:
        return f"Error reading file: {e}"

@mcp.tool()
def add_finding(target_id: str, severity: str, name: str, description: str) -> str:
    """Manually record a vulnerability finding for a specific target."""
    t = get_tools()
    return t.add_target_finding(target_id, severity, name, description) if t else "Error: Tools not loaded"

if __name__ == "__main__":
    logger.info("Starting EMMU MCP server...")
    try:
        asyncio.run(mcp.run())
    except Exception as e:
        logger.error(f"Error starting MCP server: {e}")
        print(f"Error starting MCP server: {e}", file=sys.stderr)
