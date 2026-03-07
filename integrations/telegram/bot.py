#!/usr/bin/env python3
"""
Telegram Bot Integration for Gemini CLI Listener
Forwards Telegram messages to the Gemini CLI webhook listener
"""

import glob
import logging
import os
import threading

import requests
import uvicorn
import yaml
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from telegram import Update
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

# Create downloads directory
DOWNLOADS_DIR = os.path.join(os.path.dirname(__file__), "downloads")
os.makedirs(DOWNLOADS_DIR, exist_ok=True)

# Load environment variables
load_dotenv()

# Configuration
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
GEMINI_ENDPOINT = os.getenv("GEMINI_ENDPOINT", "http://127.0.0.1:8765/event")
TELEGRAM_ALLOWED_USERS = (
    os.getenv("TELEGRAM_ALLOWED_USERS", "").split(",") if os.getenv("TELEGRAM_ALLOWED_USERS") else []
)
TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")

# Setup logging
logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", level=logging.INFO
)
logger = logging.getLogger(__name__)

# Global registries
COMMAND_TEMPLATES = {}
TELEGRAM_APP = None
PING_PORT = int(os.getenv("PING_PORT", 5001))
CHAT_ID_FILE = os.path.join(os.path.dirname(__file__), "last_chat_id.txt")


def get_active_chat_id():
    """Load the latest authorized chat ID from disk"""
    if os.path.exists(CHAT_ID_FILE):
        try:
            with open(CHAT_ID_FILE, "r") as f:
                return int(f.read().strip())
        except Exception as e:
            logger.error(f"❌ Failed to load chat ID: {e}")
    return None


def save_active_chat_id(chat_id):
    """Persist the latest authorized chat ID to disk"""
    global ACTIVE_CHAT_ID
    ACTIVE_CHAT_ID = chat_id
    try:
        with open(CHAT_ID_FILE, "w") as f:
            f.write(str(chat_id))
    except Exception as e:
        logger.error(f"❌ Failed to save chat ID: {e}")


ACTIVE_CHAT_ID = get_active_chat_id()


def register_listener():
    """Register this bot instance with the emmu bridge"""
    try:
        # Get bridge URL from GEMINI_ENDPOINT (e.g., http://127.0.0.1:8765/event)
        bridge_base = GEMINI_ENDPOINT.rsplit("/", 1)[0]
        reg_url = f"{bridge_base}/api/register-channel"
        # Since bot runs on same machine as bridge in most labs
        payload = {
            "channel_id": "telegram",
            "url": f"http://127.0.0.1:{PING_PORT}/ping",
        }
        resp = requests.post(reg_url, json=payload, timeout=5)
        if resp.status_code == 200:
            logger.info(f"✅ Registered proactive ping listener at port {PING_PORT}")
        else:
            logger.warning(f"⚠️ Registration failed: {resp.status_code}")
    except Exception as e:
        logger.error(f"❌ Could not register with bridge: {e}")


# --- Background Ping Server ---
ping_app = FastAPI()


@ping_app.post("/ping")
async def handle_ping(req: Request):
    """Bridge calls this to send a proactive message"""
    data = await req.json()
    message = data.get("message", "🔔 [System Ping]")
    severity = data.get("severity", "info")
    target_chat = data.get("chat_id") or ACTIVE_CHAT_ID

    if target_chat and TELEGRAM_APP:
        emoji = "🛡️" if severity == "warning" else "🚨" if severity == "error" else "🔔"
        full_msg = f"{emoji} **PROACTIVE ALERT** {emoji}\n\n{message}"
        await TELEGRAM_APP.bot.send_message(
            chat_id=target_chat, text=full_msg, parse_mode="Markdown"
        )
        return {"status": "ok"}
    return {"status": "no_active_chat"}


def run_ping_server():
    uvicorn.run(ping_app, host="0.0.0.0", port=PING_PORT, log_level="error")


def load_templates():
    """Load all YAML templates from the templates directory"""
    global COMMAND_TEMPLATES
    COMMAND_TEMPLATES = {}

    if not os.path.exists(TEMPLATES_DIR):
        logger.warning(f"⚠️ Templates directory not found: {TEMPLATES_DIR}")
        return

    template_files = glob.glob(os.path.join(TEMPLATES_DIR, "*.yaml"))
    for file_path in template_files:
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
                cmd_name = data.get("name")
                if cmd_name:
                    COMMAND_TEMPLATES[cmd_name] = {
                        "description": data.get("description", "No description"),
                        "template": data.get("template", "{args}"),
                    }
                    logger.info(f"✅ Loaded template command: /{cmd_name}")
        except Exception as e:
            logger.error(f"❌ Failed to load template {file_path}: {e}")


def is_user_allowed(user_id: int) -> bool:
    """Check if user is allowed to use the bot"""
    if not TELEGRAM_ALLOWED_USERS or TELEGRAM_ALLOWED_USERS == [""]:
        return True  # No restrictions if TELEGRAM_ALLOWED_USERS not set
    return str(user_id) in TELEGRAM_ALLOWED_USERS


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle /start command"""
    user = update.effective_user

    if not is_user_allowed(user.id):
        await update.message.reply_text("⛔ You are not authorized to use this bot.")
        return

    welcome_message = f"👋 Hello {user.first_name}!"
    await update.message.reply_text(welcome_message)


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle /help command"""
    if not is_user_allowed(update.effective_user.id):
        await update.message.reply_text("⛔ You are not authorized to use this bot.")
        return

    help_text = [
        "**📚 emmu Command Suite**\n",
        "**Core:**",
        "/ask <text> - General AI query",
        "/health - Check Node.js Bridge state\n",
        "**🎯 Specialized Templates:**",
    ]

    for name, info in COMMAND_TEMPLATES.items():
        help_text.append(f"/{name} - {info['description']}")

    help_text.append(
        "\n**💡 Pro Tip:** You can also just send raw text without a command!"
    )

    await update.message.reply_text("\n".join(help_text), parse_mode="Markdown")


async def ask_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle /ask command"""
    user = update.effective_user

    if not is_user_allowed(user.id):
        await update.message.reply_text("⛔ You are not authorized to use this bot.")
        return

    question = " ".join(context.args) if context.args else None

    if not question:
        await update.message.reply_text("❓ Usage: `/ask <question>`")
        return

    await context.bot.send_chat_action(
        chat_id=update.effective_chat.id, action="typing"
    )
    await process_message(update, question)


async def template_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Generic handler for template-based commands"""
    user = update.effective_user
    if not is_user_allowed(user.id):
        await update.message.reply_text("⛔ Unauthorized.")
        return

    command = update.message.text.split()[0][1:]  # Remove leading /
    # For commands with underscores or complex names in Telegram, we look it up
    config = COMMAND_TEMPLATES.get(command)

    if not config:
        return

    args = " ".join(context.args)
    if not args:
        await update.message.reply_text(f"❓ {config['description']}")
        return

    # Build the final prompt using the template
    final_prompt = config["template"].replace("{args}", args)

    await context.bot.send_chat_action(
        chat_id=update.effective_chat.id, action="typing"
    )
    await process_message(update, final_prompt)


async def health_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle /health command"""
    if not is_user_allowed(update.effective_user.id):
        return

    try:
        health_url = GEMINI_ENDPOINT.replace("/event", "/health")
        response = requests.get(health_url, timeout=5)
        if response.status_code == 200:
            data = response.json()
            await update.message.reply_text(
                f"✅ Bridge Alive\nSession: `{data.get('session')[:8]}`",
                parse_mode="Markdown",
            )
        else:
            await update.message.reply_text(f"⚠️ Status Code: {response.status_code}")
    except Exception as e:
        await update.message.reply_text(f"❌ Down: {str(e)}")


async def process_message(update: Update, text: str, files: list = None):
    """Process message by sending to Gemini endpoint"""
    user = update.effective_user
    chat = update.effective_chat

    # Store chat_id for proactive pings
    save_active_chat_id(chat.id)

    try:
        payload = {
            "text": text,
            "context": f"Telegram user @{user.username or user.first_name} (ID: {user.id})",
            "source": "telegram",
            "user_id": user.id,
            "chat_id": chat.id,
            "files": files or [],
        }

        response = requests.post(GEMINI_ENDPOINT, json=payload, timeout=None)

        if response.status_code == 200:
            data = response.json()
            reply = data.get("reply") or "No response from Gemini"

            # Ensure reply is a string
            if not isinstance(reply, str):
                reply = str(reply)

            # Smart split at 4000 chars
            for i in range(0, len(reply), 4000):
                await update.message.reply_text(reply[i : i + 4000])
        else:
            await update.message.reply_text(f"❌ Bridge Error ({response.status_code})")
    except Exception as e:
        logger.error(f"Error: {e}")
        await update.message.reply_text(f"❌ {str(e)}")


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle regular text messages and files"""
    if not is_user_allowed(update.effective_user.id):
        return

    text = update.message.text or update.message.caption or "/ask"
    files = []

    # Handle Attachments
    if update.message.document:
        doc = update.message.document
        file = await doc.get_file()
        file_path = os.path.join(DOWNLOADS_DIR, f"{doc.file_unique_id}_{doc.file_name}")
        await file.download_to_drive(file_path)
        files.append(os.path.abspath(file_path))
        logger.info(f"📁 Downloaded document: {doc.file_name}")

    if update.message.photo:
        # Get the largest photo size
        photo = update.message.photo[-1]
        file = await photo.get_file()
        file_path = os.path.join(DOWNLOADS_DIR, f"{photo.file_unique_id}.jpg")
        await file.download_to_drive(file_path)
        files.append(os.path.abspath(file_path))
        logger.info(f"🖼️ Downloaded photo: {photo.file_unique_id}.jpg")

    await context.bot.send_chat_action(
        chat_id=update.effective_chat.id, action="typing"
    )
    await process_message(update, text, files)


async def error_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle errors"""
    logger.error(f"Update {update} caused error {context.error}")

    if update and update.effective_message:
        await update.effective_message.reply_text(
            "❌ An error occurred while processing your request.\n"
            "Please try again or contact the administrator."
        )


def main():
    """Main entry point"""
    if not TELEGRAM_BOT_TOKEN:
        logger.error("❌ TELEGRAM_BOT_TOKEN missing")
        return

    # Init templates
    load_templates()

    logger.info("🚀 Starting emmu Bot...")
    logger.info(f"📡 Forwarding to: {GEMINI_ENDPOINT}")

    if TELEGRAM_ALLOWED_USERS and TELEGRAM_ALLOWED_USERS != [""]:
        logger.info(f"🔒 Restricted to users: {', '.join(TELEGRAM_ALLOWED_USERS)}")
    else:
        logger.warning("⚠️  No user restrictions (TELEGRAM_ALLOWED_USERS not set)")

    # Create application
    global TELEGRAM_APP
    application = Application.builder().token(TELEGRAM_BOT_TOKEN).build()
    TELEGRAM_APP = application

    # Start background ping server
    threading.Thread(target=run_ping_server, daemon=True).start()

    # Register with bridge after a small delay to ensure server is up
    threading.Timer(2.0, register_listener).start()

    # Register handlers
    application.add_handler(CommandHandler("start", start_command))
    application.add_handler(CommandHandler("help", help_command))
    application.add_handler(CommandHandler("ask", ask_command))
    application.add_handler(CommandHandler("health", health_command))

    # Register dynamic template commands
    for cmd_name in COMMAND_TEMPLATES.keys():
        application.add_handler(CommandHandler(cmd_name, template_handler))

    # Handle all messages (text + media)
    application.add_handler(
        MessageHandler(
            (filters.TEXT | filters.Document.ALL | filters.PHOTO) & ~filters.COMMAND,
            handle_message,
        )
    )

    # Register error handler
    application.add_error_handler(error_handler)

    # Start bot
    logger.info("✅ Bot is running! Press Ctrl+C to stop.")
    application.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
