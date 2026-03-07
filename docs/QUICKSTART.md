# emmu Quick Start

Deploy `emmu` in minutes. Ensure you have Python 3.9+ and pip installed. WSL2 is highly recommended if you plan to use Linux-based security specialists.

### 📦 Installation
Install the core lifecycle dependencies using `pip install -r requirements.txt`. This includes the FastAPI bridge, the specialist management layer, and all required communication libraries.

### 🔧 Configuration
Set up your environment by creating a `.env` file from the provided example. You'll need at least one primary LLM key (Groq, OpenAI, or Gemini) to power the reasoning engine and specialist orchestration.

### 🚀 Launch
Run the bridge with `python run.py --web`. The `--web` flag activates the management dashboard and public writeups portal. The system is ready when you see the "Manager ready" notification in your terminal.

### 🎯 Interaction
The bridge listens on port 8765 by default. Connect your Telegram bot or custom integration to the `/event` endpoint. Technical queries will automatically trigger the underlying specialist orchestrator, ensuring every prompt is handled synchronously by the right AI agent.

---
**Tip**: Check the Dashboard at `http://localhost:8765` for real-time operation tracking and logs.
