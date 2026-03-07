from agents.factory import AgentFactory

from core.core.config import Config

print(f"OLLAMA_API_BASE: {Config.OLLAMA_API_BASE}")
agents = AgentFactory.create_fallback_agents()
print("Initialized Fallback Agents:")
for agent in agents:
    print(f"- {agent.name}")

if any(a.name == "ollama-agent" for a in agents):
    print("❌ FAILED: Ollama agent still initialized!")
else:
    print("✅ SUCCESS: Ollama agent is disabled.")
