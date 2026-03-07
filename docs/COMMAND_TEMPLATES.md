# Custom Command Templates Guide

emmu allows you to extend your Telegram bot with custom "Command Templates" using YAML files. This lets you define specialized prompts for recurring tasks like bug bounty recon, CTF challenges, or code audits without writing any Python code.

## 📂 Template Location
All templates must be placed in:
`integrations/telegram/templates/`

## 🛠️ Creating a New Template
To create a new command (e.g., `/scan`), create a file named `scan.yaml` in the templates directory.

### YAML Structure
```yaml
name: scan
description: "Scan a target domain. Usage: /scan <domain>"
template: |
  I need to perform a security scan on: {args}
  
  Please provide:
  1. Nmap basic scan strategy
  2. Potential subdomains to check
  3. Common vulnerabilities for this target type
```

### Key Fields:
| Field | Description |
| :--- | :--- |
| `name` | The slash command name (e.g., `scan` becomes `/scan`). |
| `description` | The text shown in the Telegram `/help` menu. |
| `template` | The prompt sent to Gemini. Use `{args}` as a placeholder for user input. |

## 🚀 Deployment
1.  **Saved & Restart**: Save your YAML file and restart the Telegram bot (`python bot.py`).
2.  **Auto-Discovery**: The bot automatically scans the folder, registers the command, and adds it to the internal help menu.
3.  **BotFather**: If you want the command to appear in the Telegram "auto-complete" menu, you must also add it to @BotFather (see below).

## 🤖 Registering with BotFather
To make commands appear in the Telegram UI:
1.  Message [@BotFather](https://t.me/BotFather).
2.  Send `/setcommands`.
3.  Select your bot.
4.  Paste the command list (located in `docs/QUICKSTART.md` or provided in the project summary).

## 💡 Best Practices
- **Use `{args}`**: Always include the `{args}` placeholder so you can pass targets or context to the command.
- **Structured Output**: Ask Gemini to "format as a table" or "provide a step-by-step plan" inside the template for better readability in Telegram.
- **Underscores**: Telegram commands usually use underscores (e.g., `/web_audit`) rather than dashes.
