import asyncio
import json
import logging
import os

from cai.sdk.agents.mcp import MCPServerStdio, MCPServerSse
from core.core.config import Config
from core.emmu.agents.factory import AgentFactory

logger = logging.getLogger("emmu-manager")


class EmmuManager:
    def __init__(self):
        self.agents = []
        self.mcp_servers = []

    async def initialize(self):
        """Initialize all resources: MCP servers and Agents"""
        logger.info("🛠️ Initializing Emmu Manager...")
        Config.ensure_dirs()

        # 1. Start Loading MCP Servers in background
        # This prevents slow MCP handshakes from blocking the entire engine startup
        asyncio.create_task(self._load_mcp_servers_task())

        # 2. Create Initial Agents (with empty MCP list, they will update dynamically)
        self.agents = AgentFactory.create_fallback_agents(self.mcp_servers)

        logger.info(
            f"✅ Engine initialized. Agents ready. MCP servers connecting in background..."
        )

    async def _load_mcp_servers_task(self):
        """Background task to load MCP servers without blocking the main event loop"""
        await self._load_mcp_servers()
        # Refresh agents with the newly connected servers
        self.agents = AgentFactory.create_fallback_agents(self.mcp_servers)
        logger.info(f"✨ Background MCP loading complete. Total active: {len(self.mcp_servers)}")

    async def _load_mcp_servers(self):
        mcp_config_path = "mcp.json"
        if not os.path.exists(mcp_config_path):
            logger.warning("⚠️ mcp.json not found.")
            return

        try:
            with open(mcp_config_path, "r") as f:
                content = f.read().strip()
                if not content:
                    return
                config = json.loads(content)
                servers_config = config.get("mcpServers", {})

                # Load servers sequentially to prevent resource contention (npx stampede)
                for name, params in servers_config.items():
                    try:
                        await self._load_single_mcp_server(name, params)
                        # Small pause to let the OS settle between process spawns
                        await asyncio.sleep(1.5)
                    except Exception as e:
                        logger.error(f"❌ Failed to load MCP server {name}: {e}")
        except Exception as e:
            logger.error(f"❌ Error loading mcp.json: {e}")

    async def _load_single_mcp_server(self, name, params):
        """Helper to load a single MCP server with transport detection and timeout"""
        try:
            # Skip if explicitly disabled
            if params.get("enabled") is False:
                logger.info(f"⏭️ Skipping disabled MCP server: {name}")
                return

            logger.info(f"🔌 Connecting MCP Server: {name}...")
            
            # Merge env instead of replacing it to preserve PATH and other system variables
            env = os.environ.copy()
            if "env" in params:
                logger.info(f"ℹ️ Setting custom env for {name}: {list(params['env'].keys())}")
                env.update(params["env"])
                
                # WSL Interop: If we are in WSL and calling a potentially Windows command,
                # we must bridge variables via WSLENV
                if os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop"):
                    wsl_env = env.get("WSLENV", "")
                    # Add custom keys with /u flag (WSL -> Win, UTF-8)
                    new_vars = [f"{k}/u" for k in params["env"].keys() if f"{k}/" not in wsl_env]
                    if new_vars:
                        env["WSLENV"] = (wsl_env + ":" + ":".join(new_vars)).strip(":")
                        logger.debug(f"🌉 WSLENV updated: {env['WSLENV']}")

            # Prefer Linux-native commands if available to avoid interop pipe issues
            command = params["command"]
            if command == "npx" and os.path.exists("/usr/bin/npx"):
                command = "/usr/bin/npx"
            elif command == "python3" and os.path.exists("/usr/bin/python3"):
                command = "/usr/bin/python3"

            # Detect transport based on config
            if "url" in params:
                server = MCPServerSse(
                    params={
                        "url": params["url"],
                        "headers": params.get("headers"),
                        "timeout": params.get("timeout", 10),
                        "sse_read_timeout": params.get("sse_read_timeout", 300),
                    },
                    name=name
                )
            else:
                server = MCPServerStdio(
                    params={
                        "command": command,
                        "args": params.get("args", []),
                        "env": env,
                    },
                    name=name,
                )

            # Connect with a generous timeout (120s) for slow initializations (like npx downloads)
            try:
                await asyncio.wait_for(server.connect(), timeout=120)
                # Verify we can actually list tools (catches protocol corruption)
                try:
                    tools = await asyncio.wait_for(server.list_tools(), timeout=30)
                    self.mcp_servers.append(server)
                    logger.info(f"✅ Connected and verified {name} ({len(tools)} tools found)")
                except Exception as tool_err:
                    logger.error(f"⚠️ {name} connected but failed to list tools: {tool_err}")
                    await server.cleanup()
            except asyncio.TimeoutError:
                logger.error(f"❌ Timeout connecting to MCP server {name} after 120s")
                await server.cleanup()
            except Exception as e:
                logger.error(f"❌ Failed to connect to MCP server {name}: {e}")
                await server.cleanup()

        except Exception as e:
            logger.error(f"❌ Unexpected error loading MCP server {name}: {e}")

    def get_mcp_server(self, name: str):
        """Retrieve a connected MCP server by name."""
        for server in self.mcp_servers:
            if server.name == name:
                return server
        return None

    async def shutdown(self):
        logger.info("🛑 Shutting down Emmu Manager...")
        for server in self.mcp_servers:
            try:
                await server.cleanup()
            except:
                pass
        logger.info("✅ Cleanup complete.")


# Singleton instance
EMMU_MANAGER = EmmuManager()
