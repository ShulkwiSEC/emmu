import os
import shutil
from typing import List

from core.core.config import Config
from core.core.workspace import WORKSPACE_MANAGER


class FileHandler:
    @staticmethod
    def normalize_attachments(file_paths: List[str]) -> List[str]:
        """Ensures all files are localized in the workspace.
        Returns a list of absolute paths.
        """
        if file_paths is None:
            return []

        localized = []
        Config.ensure_dirs()
        localized_paths = []

        for path in file_paths:
            if os.path.isabs(path):
                # If it's already an absolute path, we can use it, but maybe copy to workspace
                if not path.startswith(Config.WORKSPACE_DIR):
                    filename = os.path.basename(path)
                    dest = os.path.join(Config.ATTACHMENTS_DIR, filename)
                    try:
                        shutil.copy2(path, dest)
                        localized_paths.append(dest)
                    except:
                        localized_paths.append(path)  # Fallback to original
                else:
                    localized_paths.append(path)
            else:
                # Relative path
                abs_path = os.path.abspath(path)
                localized_paths.append(abs_path)

        return localized_paths

    @staticmethod
    def get_workspace_context(file_paths: List[str]) -> str:
        """Generates a summary of available files and active missions for the agent prompt"""
        context = ""

        # 1. Mission Awareness
        missions = WORKSPACE_MANAGER.list_missions()
        if missions:
            context += "### Active Mission Workspaces:\n"
            for m in missions:
                context += f"- `{m}`\n"
            context += "\n"

        # 2. File Context
        if file_paths:
            context += "### Current Workspace Files:\n"
            for path in file_paths:
                filename = os.path.basename(path)
                size = os.path.getsize(path) if os.path.exists(path) else 0
                context += f"- `{filename}` ({size} bytes) | Path: {path}\n"
            context += "\n"

        return context
