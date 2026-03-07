import os

# Global registry for active integrations
# format: { name: { 'process': Popen, 'path': str, 'status': 'running'|'stopped' } }
INTEGRATIONS = {
    "telegram_bot": {
        "name": "Telegram Bot",
        "path": os.path.join("integrations", "telegram", "bot.py"),
        "process": None,
        "description": "Main Telegram interface for emmu",
    },
    "discord_bot": {
        "name": "Discord Bot",
        "path": os.path.join("integrations", "discord", "app.py"),
        "process": None,
        "description": "Discord interface for emmu" 
    }
}