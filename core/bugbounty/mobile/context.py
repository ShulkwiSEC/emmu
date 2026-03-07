"""
Mobile scan context and pipeline primitives.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

@dataclass
class MobileScanContext:
    """Immutable context passed to every mobile scan step."""

    target_id: str
    package_name: str
    workspace: str
    apk_path: Optional[str] = None
    decompiled_path: Optional[str] = None
    enabled_steps: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def is_enabled(self, step_name: str) -> bool:
        """Return True if step is enabled. Empty list → all enabled."""
        if not self.enabled_steps:
            return True
        return step_name in self.enabled_steps

    def path(self, filename: str) -> str:
        """Absolute path inside the workspace directory."""
        return os.path.join(self.workspace, filename)

    def wsl_path(self, filepath: str) -> str:
        """Convert a Windows absolute path to its WSL /mnt/… equivalent."""
        if sys.platform != "win32":
            return filepath
        filepath = filepath.replace("\\", "/")
        if ":" in filepath:
            drive, rest = filepath.split(":", 1)
            return f"/mnt/{drive.lower()}{rest}"
        return filepath

@dataclass
class MobilePipelineItem:
    """A single discovered artifact flowing through the mobile pipeline."""

    data_type: str  # 'secret' | 'endpoint' | 'finding' | 'api_route'
    value: str
    source: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
