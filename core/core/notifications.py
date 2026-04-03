import asyncio
import logging
import os
from typing import Dict, List, Optional

import httpx

from core.core.config import Config

logger = logging.getLogger("emmu.notifications")


class NotificationManager:
    def __init__(self):
        # List of registered webhooks: [{"id": "telegram", "url": "http://localhost:5001/ping"}]
        self.channels: List[Dict[str, str]] = []
        # Persistent log for notifications — stored in emmu_logs/ directory
        self.log_file = os.path.join(Config.LOGS_DIR, "notifications.log")
        self.discord_log_file = os.path.join(Config.LOGS_DIR, "discord.log")
        self._init_log()

    def _init_log(self):
        """Ensure the log file exists with a header."""
        if not os.path.exists(self.log_file):
            with open(self.log_file, "a") as f:
                f.write("--- emmu Notification History ---\n")
        if not os.path.exists(self.discord_log_file):
            with open(self.discord_log_file, "a", encoding="utf-8") as f:
                f.write("--- emmu Discord History ---\n")

    @staticmethod
    def _chunk_message(message: str, limit: int = 1800) -> List[str]:
        message = (message or "").strip()
        if not message:
            return []
        chunks = []
        while len(message) > limit:
            split_at = message.rfind("\n", 0, limit)
            if split_at <= 0:
                split_at = limit
            chunks.append(message[:split_at].strip())
            message = message[split_at:].strip()
        if message:
            chunks.append(message)
        return chunks

    def _log_to_file(self, message: str, severity: str):
        """Append a notification to the persistent log."""
        import datetime

        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(self.log_file, "a") as f:
            f.write(f"[{timestamp}] [{severity.upper()}] {message}\n")

    def _log_discord(self, action: str, detail: str, severity: str = "info"):
        import datetime

        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(self.discord_log_file, "a", encoding="utf-8") as f:
            f.write(f"[{timestamp}] [{severity.upper()}] [{action}] {detail}\n")

    def register(self, channel_id: str, url: str):
        """Register or update an integration's ping endpoint."""
        # Remove existing if same ID
        self.channels = [c for c in self.channels if c["id"] != channel_id]
        self.channels.append({"id": channel_id, "url": url})
        logger.info(f"🔔 Registered notification channel: {channel_id} -> {url}")

    async def broadcast(
        self, message: str, severity: str = "info", chat_id: Optional[int] = None
    ):
        """Send a message to all registered channels and Pushover."""
        self._log_to_file(message, severity)

        has_channels = len(self.channels) > 0
        has_pushover = bool(Config.PUSHOVER_TOKEN and Config.PUSHOVER_USER)

        if not has_channels and not has_pushover:
            logger.warning(
                "⚠️ No notification channels or Pushover configured. Ping dropped."
            )
            return

        logger.info(f"📢 Broadcasting ping: {message[:50]}...")

        async with httpx.AsyncClient() as client:
            tasks = []
            for channel in self.channels:
                tasks.append(
                    self._send_to_channel(client, channel, message, severity, chat_id)
                )

            if has_pushover:
                tasks.append(self._send_to_pushover(client, message, severity))

            await asyncio.gather(*tasks)

    async def _send_to_pushover(
        self, client: httpx.AsyncClient, message: str, severity: str
    ):
        try:
            # Map severities to Pushover priorities
            priority = 0
            if severity.lower() == "critical":
                priority = 2
            elif severity.lower() == "high":
                priority = 1

            payload = {
                "token": Config.PUSHOVER_TOKEN,
                "user": Config.PUSHOVER_USER,
                "message": message,
                "title": f"emmu Alert ({severity.upper()})",
                "priority": priority,
            }
            if priority == 2:
                payload["retry"] = 30
                payload["expire"] = 3600

            resp = await client.post(
                "https://api.pushover.net/1/messages.json", data=payload, timeout=5.0
            )
            if resp.status_code == 200:
                logger.debug("✅ Ping delivered to Pushover")
            else:
                logger.warning(
                    f"⚠️ Failed to deliver ping to Pushover: HTTP {resp.status_code} - {resp.text}"
                )
        except Exception as e:
            logger.error(f"❌ Error pinging Pushover: {e}")

    async def _send_to_channel(
        self,
        client: httpx.AsyncClient,
        channel: Dict[str, str],
        message: str,
        severity: str,
        chat_id: Optional[int] = None,
    ):
        try:
            payload = {"message": message, "severity": severity}
            if chat_id:
                payload["chat_id"] = chat_id

            resp = await client.post(channel["url"], json=payload, timeout=5.0)
            if resp.status_code == 200:
                logger.debug(f"✅ Ping delivered to {channel['id']}")
            else:
                logger.warning(
                    f"⚠️ Failed to deliver ping to {channel['id']}: HTTP {resp.status_code}"
                )
        except Exception as e:
            logger.error(f"❌ Error pinging {channel['id']} at {channel['url']}: {e}")


    @property
    def discord_enabled(self) -> bool:
        return bool(Config.DISCORD_BOT_TOKEN)

    def _discord_headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bot {Config.DISCORD_BOT_TOKEN}",
            "Content-Type": "application/json",
        }

    async def send_discord_channel_message(self, channel_id: str, message: str) -> Optional[Dict]:
        if not self.discord_enabled or not channel_id:
            self._log_discord(
                "channel_message_skip",
                f"enabled={self.discord_enabled} channel_id={channel_id or 'missing'}",
                "warning",
            )
            return None
        url = f"https://discord.com/api/v10/channels/{channel_id}/messages"
        async with httpx.AsyncClient() as client:
            last_payload = None
            for chunk in self._chunk_message(message):
                resp = await client.post(
                    url,
                    headers=self._discord_headers(),
                    json={"content": chunk},
                    timeout=15.0,
                )
                if resp.status_code not in {200, 201}:
                    self._log_discord(
                        "channel_message_error",
                        f"channel_id={channel_id} status={resp.status_code} body={resp.text[:500]}",
                        "error",
                    )
                    logger.warning(f"Discord channel message failed ({resp.status_code}): {resp.text}")
                    return None
                last_payload = resp.json()
            if last_payload:
                self._log_discord(
                    "channel_message_sent",
                    f"channel_id={channel_id} message_id={last_payload.get('id', 'unknown')}",
                )
            return last_payload

    async def get_discord_thread_by_name(self, channel_id: str, thread_name: str) -> Optional[str]:
        if not self.discord_enabled or not channel_id:
            return None
        async with httpx.AsyncClient() as client:
            try:
                threads_url = f"https://discord.com/api/v10/channels/{channel_id}/threads/active"
                resp = await client.get(threads_url, headers=self._discord_headers(), timeout=10.0)
                if resp.status_code == 200:
                    data = resp.json()
                    for t in data.get("threads", []):
                        if t.get("name") == thread_name[:100]:
                            return t.get("id")
            except Exception:
                pass
        return None

    async def create_discord_thread(self, channel_id: str, message_id: str, thread_name: str) -> Optional[Dict]:
        if not self.discord_enabled or not channel_id or not message_id:
            self._log_discord(
                "thread_create_skip",
                f"enabled={self.discord_enabled} channel_id={channel_id or 'missing'} message_id={message_id or 'missing'}",
                "warning",
            )
            return None
        # Before creating, check for existing active threads with same name or parent message
        async with httpx.AsyncClient() as client:
            try:
                threads_url = f"https://discord.com/api/v10/channels/{channel_id}/threads/active"
                resp = await client.get(threads_url, headers=self._discord_headers(), timeout=10.0)
                if resp.status_code == 200:
                    data = resp.json()
                    for t in data.get("threads", []):
                        # Match by exact name or by parent_id if provided
                        if t.get("name") == thread_name[:100] or t.get("parent_id") == message_id:
                            self._log_discord(
                                "thread_found_existing",
                                f"channel_id={channel_id} found_existing_thread_id={t.get('id')} name={t.get('name')}",
                            )
                            return t
            except Exception:
                # Non-fatal: fall through to create attempt
                pass

            url = f"https://discord.com/api/v10/channels/{channel_id}/messages/{message_id}/threads"
            payload = {
                "name": thread_name[:100],
                "auto_archive_duration": 1440,
            }
            resp = await client.post(url, headers=self._discord_headers(), json=payload, timeout=15.0)
            if resp.status_code not in {200, 201}:
                self._log_discord(
                    "thread_create_error",
                    f"channel_id={channel_id} message_id={message_id} status={resp.status_code} body={resp.text[:500]}",
                    "error",
                )
                logger.warning(f"Discord thread create failed ({resp.status_code}): {resp.text}")
                return None
            thread = resp.json()
            self._log_discord(
                "thread_created",
                f"channel_id={channel_id} message_id={message_id} thread_id={thread.get('id', 'unknown')} name={thread.get('name', thread_name[:100])}",
            )
            return thread

    async def send_discord_thread_message(self, thread_id: str, message: str) -> bool:
        if not self.discord_enabled or not thread_id:
            self._log_discord(
                "thread_message_skip",
                f"enabled={self.discord_enabled} thread_id={thread_id or 'missing'}",
                "warning",
            )
            return False
        url = f"https://discord.com/api/v10/channels/{thread_id}/messages"
        async with httpx.AsyncClient() as client:
            for chunk in self._chunk_message(message):
                resp = await client.post(
                    url,
                    headers=self._discord_headers(),
                    json={"content": chunk},
                    timeout=15.0,
                )
                if resp.status_code not in {200, 201}:
                    self._log_discord(
                        "thread_message_error",
                        f"thread_id={thread_id} status={resp.status_code} body={resp.text[:500]}",
                        "error",
                    )
                    logger.warning(f"Discord thread message failed ({resp.status_code}): {resp.text}")
                    return False
                payload = resp.json()
                self._log_discord(
                    "thread_message_sent",
                    f"thread_id={thread_id} message_id={payload.get('id', 'unknown')}",
                )
        return True


# Singleton instance
NOTIFICATION_MANAGER = NotificationManager()
