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
        self._init_log()

    def _init_log(self):
        """Ensure the log file exists with a header."""
        if not os.path.exists(self.log_file):
            with open(self.log_file, "a") as f:
                f.write("--- emmu Notification History ---\n")

    def _log_to_file(self, message: str, severity: str):
        """Append a notification to the persistent log."""
        import datetime

        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(self.log_file, "a") as f:
            f.write(f"[{timestamp}] [{severity.upper()}] {message}\n")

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


# Singleton instance
NOTIFICATION_MANAGER = NotificationManager()
