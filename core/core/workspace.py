import logging
import os

from core.core.config import Config

logger = logging.getLogger("emmu.workspace")


class WorkspaceManager:
    def __init__(self):
        self.root = Config.MAIN_WORKSPACE
        self._ensure_root()

    def _ensure_root(self):
        if not os.path.exists(self.root):
            os.makedirs(self.root, exist_ok=True)
            logger.info(f"📁 Created main workspace at: {self.root}")

    def get_mission_path(self, mission_name: str) -> str:
        """Get or create a dedicated path for a mission/program/task"""
        # Sanitize name
        sanitized = mission_name.lower().replace(" ", "-").replace("/", "-")
        mission_path = os.path.join(self.root, sanitized)

        if not os.path.exists(mission_path):
            os.makedirs(mission_path, exist_ok=True)
            # Create subfolders standard
            os.makedirs(os.path.join(mission_path, "recon"), exist_ok=True)
            os.makedirs(os.path.join(mission_path, "exploits"), exist_ok=True)
            os.makedirs(os.path.join(mission_path, "evidence"), exist_ok=True)
            logger.info(f"🎯 Initialized mission workspace: {sanitized}")

        return mission_path

    def list_missions(self):
        return [
            d
            for d in os.listdir(self.root)
            if os.path.isdir(os.path.join(self.root, d))
        ]


# Singleton
WORKSPACE_MANAGER = WorkspaceManager()
