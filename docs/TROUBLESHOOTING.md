# emmu Troubleshooting Guide

Address common issues with the `emmu` autonomous bridge. Most problems stem from environment configuration or port conflicts.

### 🚫 Port Conflicts
If you encounter an "Address already in use" error on port 8765, another instance or service is likely occupying the bridge port. Use `sudo lsof -i :8765` (Linux) or `netstat -ano | findstr :8765` (Windows) to identify and terminate the blocking process, or customize the `LISTEN_PORT` in your `.env`.

### 📦 Dependency & Pathing
Errors like `ModuleNotFoundError` indicate missing libraries or incorrect execution context. Run `pip install -r requirements.txt` to ensure the full lifecycle stack is installed. Always launch the system from the project root to ensure the local `cai` and `core` packages are discoverable.

### 🔑 Authentication & Keys
Communication failures or 401 errors usually relate to invalid API keys. Verify that your `.env` contains correct keys for Groq, OpenAI, or Gemini. Ensure the `OPENAI_BASE_URL` is set correctly for your specific provider, as the engine relies on this for all specialist reasoning.

### 🧭 Mission Routing
If a query fails to trigger a specialized mission, it likely lacked clear technical keywords. Use specific terms like "SQLi", "RCE", or "Binary" to guide the `SpecialistRouter`. You can monitor real-time routing decisions in the `emmu.log` via the dashboard.

---
**Tip**: Use the management dashboard to verify connected MCP servers and monitor live log streams for detailed diagnostic info.
