"""
emmu Master MCP Hub - Environment-Aware Multiplexer
This script acts as a single gateway, aggregating all offensive security tools.
It automatically handles path translations between Local (WSL) and Cloud (Docker).
"""

import asyncio
import json
import os
import sys
import logging
from contextlib import AsyncExitStack
from typing import Dict, List, Any, Optional

from mcp.server import Server, NotificationOptions
from mcp.server.models import InitializationOptions
from mcp.client.stdio import stdio_client, StdioServerParameters
from mcp.client.session import ClientSession
from mcp.types import Tool, CallToolResult

# Configure logging to stderr to avoid polluting JSON-RPC on stdout
logging.basicConfig(level=logging.INFO, stream=sys.stderr, 
                    format="[MCP-HUB] %(levelname)s: %(message)s")
logger = logging.getLogger("mcp-hub")

def fix_path(path: str) -> str:
    """Translate cloud paths to local WSL paths if running locally."""
    if os.path.exists(path):
        return path
    
    # If we're on WSL/Local, try to map /opt/tools to /mnt/d/Tools
    if "/opt/tools" in path:
        local_p = path.replace("/opt/tools", "/mnt/d/Tools")
        if os.path.exists(local_p):
            return local_p
            
    return path

class MCPHub:
    def __init__(self, config_path: str):
        self.config_path = config_path
        self.sessions: Dict[str, ClientSession] = {}
        self.tool_to_server: Dict[str, str] = {}
        self.server = Server("emmu-hub")
        self.exit_stack = AsyncExitStack()

    async def connect_to_server(self, name: str, config: Dict[str, Any]):
        """Connect to a sub-MCP server and index its tools."""
        try:
            cmd = fix_path(config.get("command"))
            args = [fix_path(str(a)) for p in config.get("args", []) for a in (p if isinstance(p, list) else [p])]
            env = {**os.environ, **config.get("env", {})}

            logger.info(f"🔗 Connecting to {name} ({cmd})...")
            
            server_params = StdioServerParameters(command=cmd, args=args, env=env)
            
            # Enter the context manager and keep it in our exit stack
            transport = await self.exit_stack.enter_async_context(stdio_client(server_params))
            read, write = transport
            
            session = await self.exit_stack.enter_async_context(ClientSession(read, write))
            await session.initialize()
            
            # Index tools
            result = await session.list_tools()
            for tool in result.tools:
                self.tool_to_server[tool.name] = name
            
            self.sessions[name] = session
            logger.info(f"✅ Indexed {len(result.tools)} tools from {name}")

        except Exception as e:
            logger.error(f"❌ Failed to connect to {name}: {e}")

    async def initialize_all(self):
        """Load the config and connect to all enabled servers."""
        if not os.path.exists(self.config_path):
            logger.error(f"Config file not found: {self.config_path}")
            return

        with open(self.config_path, "r") as f:
            full_config = json.load(f)
            servers = full_config.get("mcpServers", {})

        # Sequential initialization to prevent resource spikes
        for name, config in servers.items():
            if config.get("enabled", True):
                await self.connect_to_server(name, config)
                await asyncio.sleep(0.5)

    def setup_handlers(self):
        """Define the MCP server handlers for emmu's connection."""
        
        @self.server.list_tools()
        async def handle_list_tools() -> List[Tool]:
            all_tools = []
            for name, session in self.sessions.items():
                try:
                    result = await session.list_tools()
                    all_tools.extend(result.tools)
                except:
                    logger.warning(f"Failed to fetch tools from {name}")
            return all_tools

        @self.server.call_tool()
        async def handle_call_tool(name: str, arguments: Dict[str, Any]) -> CallToolResult:
            target_server = self.tool_to_server.get(name)
            if not target_server or target_server not in self.sessions:
                raise ValueError(f"Tool '{name}' not found in any connected MCP server.")
            
            session = self.sessions[target_server]
            return await session.call_tool(name, arguments)

    async def run(self):
        """Run the Master Hub on stdio."""
        from mcp.server.stdio import stdio_server
        
        # 1. Connect to all sub-servers
        await self.initialize_all()
        
        # 2. Setup handlers
        self.setup_handlers()
        
        # 3. Start our own stdio loop
        logger.info(f"⚡ emmu Hub active. Total aggregated tools: {len(self.tool_to_server)}")
        try:
            async with stdio_server() as (read, write):
                await self.server.run(
                    read,
                    write,
                    InitializationOptions(
                        server_name="emmu-hub",
                        server_version="1.0.0",
                        capabilities=self.server.get_capabilities(
                            notification_options=NotificationOptions(),
                            experimental_capabilities={},
                        ),
                    ),
                )
        finally:
            await self.exit_stack.aclose()

if __name__ == "__main__":
    # Path to the actual configurations
    config_p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mcp_configs.json")
    hub = MCPHub(config_p)
    try:
        asyncio.run(hub.run())
    except KeyboardInterrupt:
        pass
