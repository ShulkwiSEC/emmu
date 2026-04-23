import asyncio
import json
import logging
import os
from typing import List

try:
    from cai.sdk.agents.mcp import MCPServerSse, MCPServerStdio
except Exception:
    # Fallback stubs when optional cai SDK or its dependencies are missing
    class MCPServerSse:
        def __init__(self, *args, **kwargs):
            self.name = kwargs.get('name') if isinstance(kwargs.get('name'), str) else None

    class MCPServerStdio:
        def __init__(self, *args, **kwargs):
            self.name = kwargs.get('name') if isinstance(kwargs.get('name'), str) else None

from core.core.config import Config

logger = logging.getLogger("emmu-manager")


def _load_agent_factory():
    from core.emmu.agents.factory import AgentFactory

    return AgentFactory


class EmmuManager:
    def __init__(self):
        self.agents = []
        self.mcp_servers = []
        self.mcp_loading = False
        self.mcp_config_path = ""
        self.mcp_configured_servers = []
        self.mcp_server_status = {}
        self.mcp_load_error = ""

    def get_active_agent_names(self) -> List[str]:
        return [agent.name for agent in self.agents if getattr(agent, "name", None)]

    def get_enabled_bridges(self):
        from core.core.bridges.manager import BRIDGE_MANAGER

        return list(BRIDGE_MANAGER.get_enabled_bridges())

    def get_active_bridge_names(self) -> List[str]:
        return [
            bridge.bridge_id
            for bridge in self.get_enabled_bridges()
            if getattr(bridge, "bridge_id", None)
        ]

    def get_execution_backend_names(self) -> List[str]:
        return self.get_active_agent_names() + self.get_active_bridge_names()

    def has_available_execution_backend(self) -> bool:
        return bool(self.agents) or bool(self.get_enabled_bridges())

    def get_mcp_status_snapshot(self) -> dict:
        bridge_server_path = os.path.join(Config.BASE_DIR, "scripts", "mcp_emmu_server.py")
        configured = list(self.mcp_configured_servers)
        connected = [server.name for server in self.mcp_servers if getattr(server, "name", None)]
        return {
            "config_path": self.mcp_config_path,
            "loading": bool(self.mcp_loading),
            "configured_servers": configured,
            "configured_count": len(configured),
            "connected_servers": connected,
            "connected_count": len(connected),
            "status_by_server": dict(self.mcp_server_status),
            "load_error": self.mcp_load_error,
            "empty_config": bool(self.mcp_config_path and not configured),
            "bridge_stdio_server_path": bridge_server_path,
            "bridge_stdio_server_available": os.path.exists(bridge_server_path),
        }

    async def initialize(self):
        """Initialize all resources: MCP servers and Agents"""
        logger.info("Initializing Emmu Manager...")
        Config.ensure_dirs()

        # Start loading MCP servers in the background so the engine can answer sooner.
        self.mcp_loading = True
        asyncio.create_task(self._load_mcp_servers_task())

        # Create the initial in-process agent set immediately.
        try:
            self.agents = _load_agent_factory().create_fallback_agents(self.mcp_servers)
        except Exception as e:
            self.agents = []
            logger.error(f"Failed to initialize in-process agents: {e}")

        logger.info(
            "Engine initialized. Execution backends ready. MCP servers connecting in background..."
        )

    async def _load_mcp_servers_task(self):
        """Background task to load MCP servers without blocking the main event loop"""
        try:
            await self._load_mcp_servers()
            await self.refresh_agents()
            logger.info(
                f"Background MCP loading complete. Total active MCP servers: {len(self.mcp_servers)}"
            )
        finally:
            self.mcp_loading = False

    async def refresh_agents(self):
        """Dynamically reload agents based on current config and MCP servers"""
        logger.info("Refreshing Emmu Agents...")
        try:
            self.agents = _load_agent_factory().create_fallback_agents(self.mcp_servers)
        except Exception as e:
            self.agents = []
            logger.error(f"Failed to refresh in-process agents: {e}")
        logger.info(
            "Agents refreshed. "
            f"Internal active: {len(self.agents)} | "
            f"Bridges active: {len(self.get_active_bridge_names())} | "
            f"Execution backends: {len(self.get_execution_backend_names())}"
        )

    async def _load_mcp_servers(self):
        # Use absolute path for mcp.json relative to project root (2 levels up from manager.py)
        project_root = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        mcp_config_path = os.path.join(project_root, "mcp.json")
        self.mcp_config_path = mcp_config_path
        self.mcp_configured_servers = []
        self.mcp_server_status = {}
        self.mcp_load_error = ""

        if not os.path.exists(mcp_config_path):
            self.mcp_load_error = f"mcp.json not found at {mcp_config_path}"
            logger.info(f"mcp.json not found at {mcp_config_path}")
            return

        try:
            with open(mcp_config_path, "r") as f:
                config = json.load(f)

            servers_config = config.get("mcpServers", {})
            self.mcp_configured_servers = list(servers_config.keys())
            self.mcp_server_status = {name: "configured" for name in self.mcp_configured_servers}
            if not servers_config:
                self.mcp_load_error = "mcp.json contains no configured MCP servers"
                logger.info("Empty mcpServers in mcp.json")
                return

            semaphore = asyncio.Semaphore(Config.get("MCP_LOAD_CONCURRENCY", 4))

            async def _load_with_sem(name, params):
                async with semaphore:
                    try:
                        await self._load_single_mcp_server(name, params)
                    except Exception as e:
                        logger.error(f"Failed to parallel load {name}: {e}")

            tasks = [
                _load_with_sem(name, params) for name, params in servers_config.items()
            ]

            await asyncio.gather(*tasks)

        except Exception as e:
            self.mcp_load_error = str(e)
            logger.error(f"Error loading mcp.json: {e}")

    async def _load_single_mcp_server(self, name, params):
        """Helper to load a single MCP server with transport detection and timeout"""
        try:
            if params.get("enabled") is False:
                self.mcp_server_status[name] = "disabled"
                logger.info(f"Skipping disabled MCP server: {name}")
                return

            self.mcp_server_status[name] = "connecting"
            logger.info(f"Connecting MCP Server: {name}...")

            env = os.environ.copy()
            if "env" in params:
                logger.info(f"Setting custom env for {name}: {list(params['env'].keys())}")
                env.update(params["env"])

                if os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop"):
                    wsl_env = env.get("WSLENV", "")
                    new_vars = [
                        f"{k}/u"
                        for k in params["env"].keys()
                        if f"{k}/" not in wsl_env
                    ]
                    if new_vars:
                        env["WSLENV"] = (
                            wsl_env + ":" + ":".join(new_vars)
                        ).strip(":")
                        logger.debug(f"WSLENV updated: {env['WSLENV']}")

            command = params["command"]
            if command == "npx" and os.path.exists("/usr/bin/npx"):
                command = "/usr/bin/npx"
            elif command == "python3" and os.path.exists("/usr/bin/python3"):
                command = "/usr/bin/python3"

            if "url" in params:
                server = MCPServerSse(
                    params={
                        "url": params["url"],
                        "headers": params.get("headers"),
                        "timeout": params.get("timeout", 10),
                        "sse_read_timeout": params.get("sse_read_timeout", 300),
                    },
                    name=name,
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

            try:
                await asyncio.wait_for(server.connect(), timeout=120)
                try:
                    tools = await asyncio.wait_for(server.list_tools(), timeout=30)
                    self.mcp_servers.append(server)
                    self.mcp_server_status[name] = f"connected ({len(tools)} tools)"
                    logger.info(
                        f"Connected and verified {name} ({len(tools)} tools found)"
                    )
                except Exception as tool_err:
                    self.mcp_server_status[name] = f"tool-list failed: {tool_err}"
                    logger.error(
                        f"{name} connected but failed to list tools: {tool_err}"
                    )
                    await server.cleanup()
            except asyncio.TimeoutError:
                self.mcp_server_status[name] = "timeout"
                logger.error(f"Timeout connecting to MCP server {name} after 120s")
                await server.cleanup()
            except Exception as e:
                self.mcp_server_status[name] = f"connect failed: {e}"
                logger.error(f"Failed to connect to MCP server {name}: {e}")
                await server.cleanup()

        except Exception as e:
            self.mcp_server_status[name] = f"error: {e}"
            logger.error(f"Unexpected error loading MCP server {name}: {e}")

    def get_mcp_server(self, name: str):
        """Retrieve a connected MCP server by name."""
        for server in self.mcp_servers:
            if server.name == name:
                return server
        return None

    async def shutdown(self):
        logger.info("Shutting down Emmu Manager...")
        for server in self.mcp_servers:
            try:
                await server.cleanup()
            except Exception:
                pass
        logger.info("Cleanup complete.")


EMMU_MANAGER = EmmuManager()
