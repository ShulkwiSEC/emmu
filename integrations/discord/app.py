#!/usr/bin/env python3
"""
Discord Bot Integration for EMMU CLI Listener
Forwards Discord messages to the EMMU CLI webhook listener
"""

import glob
import json
import logging
import os
import threading

import aiohttp
import discord
import requests
import uvicorn
import yaml
from discord.ext import commands
from dotenv import load_dotenv
from fastapi import FastAPI, Request

# Create downloads directory
DOWNLOADS_DIR = os.path.join(os.path.dirname(__file__), "workspace/attachments")
os.makedirs(DOWNLOADS_DIR, exist_ok=True)

# Load environment variables
load_dotenv()

# Configuration
DISCORD_TOKEN = os.getenv("DISCORD_BOT_TOKEN")
# Try GEMINI_ENDPOINT first (consistency with Telegram), then EMMU_ENDPOINT (legacy/alt)
EMMU_ENDPOINT = os.getenv("GEMINI_ENDPOINT") or os.getenv("EMMU_ENDPOINT") or "http://127.0.0.1:8765/event"
COMMAND_PREFIX = os.getenv("COMMAND_PREFIX", "!")
DISCORD_ALLOWED_USERS = (
    os.getenv("DISCORD_ALLOWED_USERS", "").split(",") if os.getenv("DISCORD_ALLOWED_USERS") else []
)
TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")


# Setup logging
logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", level=logging.INFO
)
logger = logging.getLogger(__name__)

# Global registries
COMMAND_TEMPLATES = {}
DISCORD_APP = None # Will be set to the bot instance
PING_PORT = int(os.getenv("PING_PORT", 5001))
CHAT_ID_FILE = os.path.join(os.path.dirname(__file__), "last_chat_id.txt")
CAMPAIGN_THREADS_FILE = os.path.join(os.path.dirname(__file__), "campaign_threads.json")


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


def load_campaign_threads():
    if not os.path.exists(CAMPAIGN_THREADS_FILE):
        return {}
    try:
        with open(CAMPAIGN_THREADS_FILE, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def save_campaign_threads(mapping):
    try:
        with open(CAMPAIGN_THREADS_FILE, "w", encoding="utf-8") as handle:
            json.dump(mapping, handle, indent=2)
    except Exception as exc:
        logger.error(f"❌ Failed to save campaign thread mapping: {exc}")


CAMPAIGN_THREADS = load_campaign_threads()


def register_listener():
    """Register this bot instance with the emmu bridge"""
    try:
        # Get bridge URL from EMMU_ENDPOINT (e.g., http://127.0.0.1:8765/event)
        bridge_base = EMMU_ENDPOINT.rsplit("/", 1)[0]
        reg_url = f"{bridge_base}/api/register-channel"
        # Since bot runs on same machine as bridge in most labs
        payload = {
            "channel_id": "discord",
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

    if target_chat and DISCORD_APP:
        emoji = "🛡️" if severity == "warning" else "🚨" if severity == "error" else "🔔"
        full_msg = f"{emoji} **PROACTIVE ALERT** {emoji}\n\n{message}"
        try:
            # Discord requires a channel object to send messages
            channel = DISCORD_APP.get_channel(target_chat) # chat_id for Discord is channel ID
            if channel:
                await channel.send(full_msg)
            else:
                logger.warning(f"❌ Discord channel {target_chat} not found for proactive message.")
        except Exception as e:
            logger.error(f"❌ Failed to send proactive message to Discord channel {target_chat}: {e}")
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
    if not DISCORD_ALLOWED_USERS or DISCORD_ALLOWED_USERS == [""]:
        return True  # No restrictions if DISCORD_ALLOWED_USERS not set
    return str(user_id) in DISCORD_ALLOWED_USERS


# Bot setup
intents = discord.Intents.default()
intents.message_content = True
bot = commands.Bot(command_prefix=COMMAND_PREFIX, intents=intents, help_command=None)
DISCORD_APP = bot # Assign the bot instance to DISCORD_APP for proactive messages


@bot.event
async def on_ready():
    """Called when bot is ready"""
    print(f"✅ {bot.user} is connected to Discord!")
    print(f"📡 Forwarding to: {EMMU_ENDPOINT}")
    print(f"🎯 Command prefix: {COMMAND_PREFIX}")
    logger.info(f"✅ {bot.user} is connected to Discord!")
    logger.info(f"📡 Forwarding to: {EMMU_ENDPOINT}")
    logger.info(f"🎯 Command prefix: {COMMAND_PREFIX}")

async def extract_attachments(message):
    """Extract and download attachments from a Discord message"""
    files = []
    for attachment in message.attachments:
        if attachment.filename:
            # Use attachment.id to ensure uniqueness and avoid collisions/overwrites
            safe_filename = f"{attachment.id}_{attachment.filename}"
            file_path = os.path.join(DOWNLOADS_DIR, safe_filename)
            try:
                await attachment.save(file_path)
                files.append(os.path.abspath(file_path))
                logger.info(f"📁 Downloaded attachment: {attachment.filename} -> {safe_filename}")
            except Exception as e:
                logger.error(f"❌ Failed to download attachment {attachment.filename}: {e}")
    return files

def get_campaign_id_for_channel(channel_id: int):
    for campaign_id, thread_id in CAMPAIGN_THREADS.items():
        if int(thread_id) == int(channel_id):
            return campaign_id
    return None


async def ensure_campaign_thread(ctx, campaign_id: str):
    existing_id = CAMPAIGN_THREADS.get(campaign_id)
    if existing_id and DISCORD_APP:
        existing = DISCORD_APP.get_channel(int(existing_id))
        if existing:
            return existing

    channel = ctx.channel
    if isinstance(channel, discord.Thread):
        CAMPAIGN_THREADS[campaign_id] = channel.id
        save_campaign_threads(CAMPAIGN_THREADS)
        return channel

    if not isinstance(channel, discord.TextChannel):
        return channel

    starter = getattr(ctx, "message", None)
    if starter:
        thread = await starter.create_thread(
            name=f"analysis-{campaign_id[:8]}",
            auto_archive_duration=1440,
        )
    else:
        thread = await channel.create_thread(
            name=f"analysis-{campaign_id[:8]}",
            type=discord.ChannelType.public_thread,
        )
    CAMPAIGN_THREADS[campaign_id] = thread.id
    save_campaign_threads(CAMPAIGN_THREADS)
    return thread


async def process_message(ctx, text: str, files: list = None, campaign_id: str = None):
    """Process message by sending to EMMU endpoint"""
    user = ctx.author
    channel = ctx.channel

    # Store chat_id for proactive pings (Discord uses channel ID for this)
    save_active_chat_id(channel.id)

    try:
        payload = {
            "text": text,
            "context": f"Discord user {user.name} in #{channel.name}",
            "source": "discord",
            "user_id": user.id,
            "chat_id": channel.id, # Use channel.id as chat_id for Discord
            "files": files or [],
        }
        if campaign_id:
            payload["campaign_id"] = campaign_id

        async with aiohttp.ClientSession() as session:
            async with session.post(
                EMMU_ENDPOINT,
                json=payload,
                timeout=aiohttp.ClientTimeout(total=300), # Increased timeout for larger payloads
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    reply = data.get("reply") or "No response from EMMU"

                    # Ensure reply is a string
                    if not isinstance(reply, str):
                        reply = str(reply)

                    target_ctx = ctx
                    if campaign_id:
                        target_channel = await ensure_campaign_thread(ctx, campaign_id)
                        if target_channel:
                            target_ctx = target_channel

                    # Split long messages (Discord limit: 2000 chars)
                    if len(reply) > 2000:
                        chunks = [
                            reply[i : i + 2000] for i in range(0, len(reply), 2000)
                        ]
                        for chunk in chunks:
                            await target_ctx.send(chunk)
                    else:
                        await target_ctx.send(reply)
                else:
                    await ctx.send(f"❌ Bridge Error ({response.status})")
    except aiohttp.ClientError as e:
        logger.error(f"❌ Connection error: {str(e)}")
        await ctx.send(f"❌ Connection error: {str(e)}")
    except Exception as e:
        logger.error(f"❌ Error: {e}")
        await ctx.send(f"❌ Error: {str(e)}, 🏌️ please try again later.")


@bot.command(name="ask")
async def ask_command(ctx, *, question: str = None):
    """
    Ask emmu a question
    Usage: !ask <your question>
    """
    user = ctx.author
    if not is_user_allowed(user.id):
        await ctx.send("⛔ You are not authorized to use this bot.")
        return

    # In case of only attachments and no text
    question_text = question or ""
    
    files = await extract_attachments(ctx.message)
    
    if not question_text and not files:
        await ctx.send("❓ Usage: `!ask <question>` or upload a file.")
        return

    async with ctx.typing():
        await process_message(ctx, question_text, files)

@bot.command(name="campaign")
async def campaign_command(ctx, campaign_id: str = None, *, question: str = None):
    """Continue or start a campaign-scoped Discord thread."""
    user = ctx.author
    if not is_user_allowed(user.id):
        await ctx.send("⛔ You are not authorized to use this bot.")
        return
    if not campaign_id:
        await ctx.send(f"❓ Usage: `{COMMAND_PREFIX}campaign <campaign_id> <question>`")
        return

    files = await extract_attachments(ctx.message)
    text = question or ""
    if not text and not files:
        await ctx.send("❓ Provide a question or attachment for the campaign thread.")
        return

    async with ctx.typing():
        await process_message(ctx, text, files, campaign_id=campaign_id.strip())

@bot.command(name="start")
async def start_command(ctx):
    """Handle /start command"""
    user = ctx.author
    if not is_user_allowed(user.id):
        await ctx.send("⛔ You are not authorized to use this bot.")
        return
    welcome_message = f"👋 Hello {user.display_name}!"
    await ctx.send(welcome_message)

@bot.command(name="help")
async def help_command(ctx):
    """Handle /help command"""
    user = ctx.author
    if not is_user_allowed(user.id):
        await ctx.send("⛔ You are not authorized to use this bot.")
        return

    help_text = [
        "**📚 EMMU Command Suite**\n",
        "**Core:**",
        f"`{COMMAND_PREFIX}ask <text>` - General AI query (supports attachments)",
        f"`{COMMAND_PREFIX}campaign <id> <text>` - Campaign-scoped query with thread logging",
        f"`{COMMAND_PREFIX}health` - Check Bridge state\n",
        "**🎯 Specialized Templates:**",
    ]

    for name, info in COMMAND_TEMPLATES.items():
        help_text.append(f"`{COMMAND_PREFIX}{name}` - {info['description']}")

    help_text.append(
        f"\n**💡 Pro Tip:** You can also just send raw text or files without a command!"
    )

    await ctx.send("\n".join(help_text))

@bot.command(name="template_handler")
async def template_handler(ctx, *, args: str = None):
    """Generic handler for template-based commands"""
    user = ctx.author
    if not is_user_allowed(user.id):
        await ctx.send("⛔ Unauthorized.")
        return

    command = ctx.invoked_with # The command name that was used
    config = COMMAND_TEMPLATES.get(command)

    if not config:
        return

    if not args:
        await ctx.send(f"❓ {config['description']}")
        return

    # Build the final prompt using the template
    final_prompt = config["template"].replace("{args}", args)
    
    # Template commands also support attachments
    files = await extract_attachments(ctx.message)

    async with ctx.typing():
        await process_message(ctx, final_prompt, files)

@bot.command(name="health")
async def health_command(ctx):
    """Handle /health command"""
    user = ctx.author
    if not is_user_allowed(user.id):
        await ctx.send("⛔ You are not authorized to use this bot.")
        return

    try:
        health_url = EMMU_ENDPOINT.replace("/event", "/health")
        async with aiohttp.ClientSession() as session:
            async with session.get(
                health_url, timeout=aiohttp.ClientTimeout(total=10)
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    await ctx.send(
                        f"✅ Bridge Alive\nSession: `{data.get('session', 'N/A')[:8]}`"
                    )
                else:
                    await ctx.send(f"⚠️ Listener returned status {response.status}")
    except Exception as e:
        await ctx.send(f"❌ Health check failed: {str(e)}")

async def handle_message(message):
    """Handle regular text messages and files"""
    if not is_user_allowed(message.author.id):
        return

    # In server channels (guilds), only respond if mentioned OR if it's a DM
    is_dm = message.guild is None
    is_mentioned = bot.user in message.mentions

    if not is_dm and not is_mentioned:
        # If it's a server message but not a mention, we might still want to 
        # download attachments if the user wants to reference them later,
        # but we DON'T trigger a process_message/response.
        # However, to avoid spamming the bridge, let's just return.
        return

    text = message.content
    files = await extract_attachments(message)
    inferred_campaign_id = get_campaign_id_for_channel(message.channel.id)

    # Process if not a command and (text or files)
    if not text.startswith(COMMAND_PREFIX) and (text or files):
        ctx = await bot.get_context(message)
        async with ctx.typing():
            # If it was a mention, clean the text
            if is_mentioned:
                text = (
                    text.replace(f"<@{bot.user.id}>", "")
                    .replace(f"<@!{bot.user.id}>", "")
                    .strip()
                )
            await process_message(ctx, text, files, campaign_id=inferred_campaign_id)

async def error_handler(ctx, error):
    """Handle errors"""
    logger.error(f"Discord Command Error: {error}")

    if isinstance(error, commands.CommandNotFound):
        # We handle non-commands in on_message, so this might not be reached
        # unless it's a mistyped command prefix
        pass 
    elif isinstance(error, commands.MissingRequiredArgument):
        await ctx.send(f"❌ Missing argument for command `{ctx.command.name}`. Check `{COMMAND_PREFIX}help`.")
    else:
        await ctx.send(
            "❌ An error occurred while processing your request.\n"
            "Please try again or contact the administrator."
        )

def main():
    """Main entry point"""
    if not DISCORD_TOKEN:
        print("❌ Error: DISCORD_BOT_TOKEN not set in environment")
        print("Please set it in .env file or environment variables")
        return

    print("🚀 Starting Discord bot...")
    logger.info("🚀 Starting Discord bot...")

    if DISCORD_ALLOWED_USERS and DISCORD_ALLOWED_USERS != [""]:
        logger.info(f"🔒 Restricted to users: {', '.join(DISCORD_ALLOWED_USERS)}")
    else:
        logger.warning("⚠️  No user restrictions (DISCORD_ALLOWED_USERS not set)")

    # Init templates
    load_templates()

    # Start background ping server
    threading.Thread(target=run_ping_server, daemon=True).start()

    # Register with bridge after a small delay to ensure server is up
    threading.Timer(2.0, register_listener).start()

    # Register dynamic template commands
    for name in COMMAND_TEMPLATES.keys():
        # Create a dynamic command for each template
        @bot.command(name=name)
        async def dynamic_template_command(ctx, *, args: str = None):
            await template_handler(ctx, args=args)
        # Add the dynamic command to the bot
        bot.add_command(dynamic_template_command)

    # Handle all messages (text + media) that are not commands
    @bot.event
    async def on_message(message):
        if message.author.bot:
            return
    
        # 🔒 Block unauthorized users immediately
        if not is_user_allowed(message.author.id):
            return

        ctx = await bot.get_context(message)
        
        # 1. Process commands if prefix is present
        if ctx.valid:
            await bot.process_commands(message)
            return
    
        # 2. Mention trigger (Real Mention or Soft Mention)
        is_dm = message.guild is None
        # Check for real mention object
        is_mentioned = bot.user in message.mentions
        
        # Check for "soft mention" (typing bot name as text, e.g. "@emmu" or "@ emmu")
        bot_name_patterns = [
            f"@{bot.user.name.lower()}",
            f"@ {bot.user.name.lower()}",
            "@emmu",
            "@ emmu"
        ]
        
        # If there's a display name (nickname), check that too
        if message.guild and message.guild.me.display_name:
            dn = message.guild.me.display_name.lower()
            bot_name_patterns.append(f"@{dn}")
            bot_name_patterns.append(f"@ {dn}")

        content_lower = message.content.lower()
        soft_mention_found = any(pattern in content_lower for pattern in bot_name_patterns)

        if is_dm or is_mentioned or soft_mention_found:
            cleaned = message.content
            # If it was a mention, we might want to clean the trigger out of the text
            if is_mentioned:
                cleaned = (
                    cleaned.replace(f"<@{bot.user.id}>", "")
                    .replace(f"<@!{bot.user.id}>", "")
                )
            
            # If it was a soft mention, clean those too
            if soft_mention_found:
                for pattern in bot_name_patterns:
                    # Case insensitive replacement for soft mentions
                    import re
                    cleaned = re.sub(re.escape(pattern), "", cleaned, flags=re.IGNORECASE)
            
            cleaned = cleaned.strip()
            
            files = await extract_attachments(message)
            if cleaned or files:
                async with ctx.typing():
                    await process_message(ctx, cleaned, files)
            return
    
        # 3. Regular message or attachment (non-command, non-mention) - Handled by handle_message
        # But handle_message already has the DM/Mention logic, so we call it as fallback
        await handle_message(message)

    # Start bot
    logger.info("✅ Bot is running! Press Ctrl+C to stop.")
    bot.run(DISCORD_TOKEN)


if __name__ == "__main__":
    main()
