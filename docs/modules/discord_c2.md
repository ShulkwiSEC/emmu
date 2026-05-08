# Discord Command & Control (C2)

In autonomous security operations, operators need to monitor the AI's progress without being tethered to a terminal. 

> [!NOTE]
> **The Problem:** Long-running AI tasks (like fuzzing or binary analysis) can take hours. If the AI finds a critical vulnerability, the operator needs immediate notification, along with the context required to take over manually if necessary.
> 
> **The Solution:** Emmu integrates natively with Discord, treating it as a Command & Control (C2) interface. It broadcasts critical findings, creates per-target tracking threads, and allows for Human-in-the-Loop interventions.

---

## 1. The Discord Notification Manager

Emmu exposes two specific tools to the AI for Discord interaction:
1. `notify_discord`: Sends a generic message or alert to a configured channel.
2. `broadcast_finding`: Formats a validated vulnerability (including severity, Proof of Concept, and target details) and pushes it as an embedded alert.

### Thread Logging for CTFs and Campaigns
When Emmu solves a CTF challenge or processes a target in `emmuOEC`, it does not just spam a main channel. It creates a **dedicated Discord thread** for that specific challenge or target.

All terminal outputs, solver script execution logs, and flag verifications are mirrored into this thread. This ensures that if the AI fails or halts, an operator can read the thread, understand the exact state of the challenge, and continue manually without starting from scratch.

---

## 2. Setting Up the Discord C2

To enable Emmu's Discord capabilities, you must create a Discord Bot via the Discord Developer Portal and retrieve its Token.

### Configuration
Add your Discord Bot Token to the `.env` file:
```ini
DISCORD_BOT_TOKEN="MTEx..."
```

*(Note: Depending on the specific branch of Emmu you are running, you may also need to specify a `DISCORD_CHANNEL_ID` in the environment variables or UI settings for default routing).*

---

## 3. Human-in-the-Loop Interaction

Discord is not just for logging; it is bidirectional. By utilizing Emmu's Discord Bot Integration, operators can send commands directly back to the Emmu Orchestrator from their phone or desktop.

**Example C2 Commands via Discord:**
- `@emmu /status` -> Retrieve the current active targets.
- `@emmu Pause scanning on example.com.` -> Emmu intercepts the message, suspends the pipeline, and awaits further manual instruction.

This creates a seamless hybrid workflow: **AI Execution + Human Oversight.**
