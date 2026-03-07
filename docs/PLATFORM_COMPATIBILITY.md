# Platform Compatibility Guide

## Supported Platforms

emmu's Node.js Bridge and `/listen` suite are designed for seamless operation across modern operating systems:

- ✅ **Windows** (10, 11) — Optimized with PowerShell integration.
- ✅ **macOS** (10.15+ )
- ✅ **Linux** (Ubuntu, Debian, Kali, etc.)

## Minimum Requirements

- **Node.js**: Version 20 or higher is required for the Core Bridge.
- **Python**: Version 3.10+ is required for the Telegram and Discord bots (integrations).
- **Gemini CLI**: Must be installed and configured in your system path.

## Background Process Management

### Windows (Optimized)
Previously, Windows was limited to foreground-only operation. emmu v2.0 now supports **true background operation** on Windows:

- **Launch**: `/listen:start` uses PowerShell's `Start-Process` with `-WindowStyle Hidden` to run the bridge as a background task.
- **Tracking**: Instead of unreliable PID files, we use native networking checks (`Get-NetTCPConnection`) to verify if the bridge is active on port 8765.
- **Management**: `/listen:stop` automatically finds and terminates the process owning the bridge port.

### Unix/Linux/macOS
- **Standard Node.js Execution**: Runs natively as a resident process.
- **Persistence**: Can be managed via standard process managers like `pm2` or run in a `screen`/`tmux` session.
- **Termination**: Responds to standard termination signals for graceful shutdown.

## Path & Command Compatibility

The system uses cross-platform path resolution and dynamic environment detection to ensure identical behavior regardless of OS:

| Feature | Windows | macOS/Linux |
|---------|---------|-------------|
| **Bridge Engine** | `node scripts/bridge.mjs` | `node scripts/bridge.mjs` |
| **Command Suite** | PowerShell-powered TOML | Shell-compatible TOML |
| **Port** | 8765 (Default) | 8765 (Default) |
| **Integrations** | Python `requests` | Python `requests` |

## Installation Differences

### Windows (PowerShell)
```powershell
# Install Node.js dependencies
npm install express uuid

# Launch
/listen:start
```

### Unix/Linux/macOS
```bash
# Install Node.js dependencies
npm install express uuid

# Launch
/listen:start
```

## Troubleshooting by Platform

### Windows
- **Port Conflict**: If port 8765 is in use, the bridge will fail to start. Use `netstat -ano | findstr :8765` to identify the conflicting process.
- **Execution Policy**: Ensure your PowerShell execution policy allows running scripts.

### Linux/macOS
- **Node Permissions**: Ensure your user has permissions to bind to local ports.
- **Environment**: If `node` is not in your path, update the `.toml` commands in `commands/listen/` with the absolute path to your node binary.

## Summary

✅ **Identical Functionality**: The Node.js Bridge behaves exactly the same on all platforms.
✅ **Resident Engine**: All platforms benefit from the high-performance, in-memory Gemini engine.
✅ **No More PID Files**: Management is now port-centric, making it far more robust.
