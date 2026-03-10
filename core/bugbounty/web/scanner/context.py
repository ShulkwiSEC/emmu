"""
Scan context and pipeline primitives.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# ── ScanContext ───────────────────────────────────────────────────────────────


@dataclass
class ScanContext:
    """Immutable context passed to every scan step."""

    target_id: str
    domain: str
    workspace: str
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


# ── PipelineItem ──────────────────────────────────────────────────────────────


@dataclass
class PipelineItem:
    """A single discovered artifact flowing through the pipeline."""

    data_type: str  # 'subdomain' | 'endpoint' | 'ip' | 'port'
    value: str
    source: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


# ── ToolOutputSanitizer ───────────────────────────────────────────────────────


class ToolOutputSanitizer:
    """Strip ANSI colours, ASCII art, progress bars from CLI tool output."""

    ANSI_ESCAPE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
    PROGRESS_CHARS = re.compile(r"[\u2580-\u259F\u25A0-\u25FF\u2800-\u28FF]|[▁▂▃▄▅▆▇█]")
    ASCII_ART = re.compile(r"[┌┐└┘├┤┬┴┼─│╭╮╯╰]")
    SPINNERS = re.compile(r"[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏✓✗✔✖→⇒▶▼◀▲]")
    BOX_CHARS = re.compile(r"[\u2500-\u257F]")

    _NOISE = [
        re.compile(r"^[\s\-\=\*\_\#\━\─\═]+$"),
        re.compile(r"^\d+%$"),
        re.compile(r"^\d+/\d+$"),
        re.compile(r"^\[[\d\s/%\-\.]+\]\s*$"),  # More specific: only numbers/dots/percents in brackets
        re.compile(r"^\\.+$"),
    ]

    @classmethod
    def clean(cls, text: str) -> str:
        if not text:
            return ""
        
        # If the whole line looks like a JSON object, don't clean it (keep it for the parser)
        if text.strip().startswith("{") and text.strip().endswith("}"):
            return text.strip()

        text = cls.ANSI_ESCAPE.sub("", text)
        text = cls.PROGRESS_CHARS.sub("", text)
        # Avoid stripping checkmarks or arrows if they might be valid data separators
        # but keep removing common spinners
        text = cls.SPINNERS.sub("", text)
        text = cls.ASCII_ART.sub("", text)
        text = cls.BOX_CHARS.sub("", text)
        text = text.replace("\r", "\n")
        lines = []
        for line in text.split("\n"):
            line = line.strip()
            # Only apply noise filters to short lines or lines that don't look like URLs
            if line:
                is_noise = any(p.match(line) for p in cls._NOISE)
                if not is_noise:
                    lines.append(line)
        return "\n".join(lines)

    @classmethod
    def parse_subdomain(cls, line: str) -> Optional[str]:
        """Extract a clean subdomain from a subfinder-style line."""
        line = cls.clean(line).strip()
        if line and "." in line and " " not in line and not line.startswith("http"):
            return line.lower()
        return None

    @classmethod
    def parse_httpx_line(cls, line: str) -> Optional[Dict]:
        """Parse httpx text output → {url, status_code, title, tech}."""
        line = cls.clean(line)
        if not line or not line.startswith(("http://", "https://")):
            return None
        pattern = r"^(https?://\S+)\s*(?:\[(\d+)\])?\s*(?:\[([^\]]+)\])?\s*(?:\[([^\]]+)\])?\s*(?:\[([^\]]+)\])?\s*(?:\[([^\]]+)\])?"
        m = re.match(pattern, line)
        if m:
            # httpx output is variable, tech/title/ip order can shift but usually tech/ip are last
            # We'll take a heuristic approach:
            groups = [g for g in m.groups() if g]
            # groups[0] is always URL
            # The others are bracketed values
            res = {
                "url": groups[0],
                "status_code": "",
                "title": "",
                "tech": "",
                "ip": "",
            }
            if len(groups) > 1:
                res["status_code"] = groups[1]

            # Find IP (simple regex for IPv4)
            for g in groups[1:]:
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", g):
                    res["ip"] = g
                elif g.isdigit() and len(g) < 4:
                    res["status_code"] = g
                elif not res["title"] and len(g) > 4:
                    res["title"] = g
                else:
                    res["tech"] = g
            return res
        return {
            "url": line.split()[0],
            "status_code": "",
            "title": "",
            "tech": "",
            "ip": "",
        }

    @classmethod
    def parse_naabu_line(cls, line: str) -> Optional[Dict]:
        """Parse naabu host:port output."""
        line = cls.clean(line).strip()
        if ":" in line:
            host, _, port = line.rpartition(":")
            if port.isdigit():
                return {"host": host, "port": int(port)}
        return None

    @classmethod
    def extract_json_objects(cls, text: str) -> List[Dict]:
        objects = []
        for line in text.split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                if line.startswith(("{", "[")):
                    objects.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        return objects
