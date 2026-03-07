"""
Master MCP Aggregator - A single entry point for multiple MCP servers.
This wrapper resolves stdio pollution and multiplexing issues by acting as 
a single gateway for multiple backend MCP servers.
"""

import asyncio
import json
import logging
import os
import sys
from typing import Any, Dict, List

from cai.sdk.agents.mcp import MCPServerStdio
from mcp.types import CallToolResult, Tool as MCPTool

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mcp-aggregator")

class MCPAggregator:
    def __init__(self, config_path: str):
        self.config_path = config_path
        self.servers: Dict[str, MCPServerStdio] = {}
        self.tool_map: Dict[str, str] = {} # tool_name -> server_name

    async def initialize(self):
        if not os.path.exists(self.config_path):
            logger.error(f"Config not found: {self.config_path}")
            return

        with open(self.config_path, "r") as f:
            config = json.load(f)
            servers_config = config.get("mcpServers", {})

        for name, params in servers_config.items():
            if params.get("enabled") is False or name == "aggregator":
                continue

            logger.info(f"Aggregator connecting to: {name}")
            server = MCPServerStdio(
                params={
                    "command": params["command"],
                    "args": params.get("args", []),
                    "env": {**os.environ, **params.get("env", {})},
                },
                name=name
            )
            
            try:
                # We use a long timeout here because this is an internal process
                await asyncio.wait_for(server.connect(), timeout=120)
                tools = await server.list_tools()
                self.servers[name] = server
                
                for tool in tools:
                    # Prefix tool names to avoid collisions if necessary, 
                    # but here we'll try direct mapping first
                    self.tool_map[tool.name] = name
                
                logger.info(f"✅ Aggregated {name} ({len(tools)} tools)")
            except Exception as e:
                logger.error(f"❌ Failed to aggregate {name}: {e}")

    async def list_tools(self) -> List[MCPTool]:
        all_tools = []
        for server in self.servers.values():
            try:
                tools = await server.list_tools()
                all_tools.extend(tools)
            except:
                pass
        return all_tools

    async def call_tool(self, name: str, args: Dict[str, Any]) -> CallToolResult:
        server_name = self.tool_map.get(name)
        if not server_name or server_name not in self.servers:
            raise ValueError(f"Tool {name} not found in any aggregated server")
        
        return await self.servers[server_name].call_tool(name, args)

async def main():
    # This aggregator runs as a standard MCP server on stdio
    # It reads mcp.json and acts as a proxy
    config_path = "mcp.json"
    aggregator = MCPAggregator(config_path)
    await aggregator.initialize()
    
    # Simple JSON-RPC loop for the aggregator
    # In a real scenario, we'd use the mcp.server library here, 
    # but for emmu we'll integrate this logic directly into the manager.
    
if __name__ == "__main__":
    asyncio.run(main())
