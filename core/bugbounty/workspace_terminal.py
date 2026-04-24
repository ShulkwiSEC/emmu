from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from core.bugbounty.targets import TARGET_MANAGER

# Strip ANSI/VT100 escape sequences and OSC title sequences from terminal output
_ANSI_RE = re.compile(
    r'(\x1b'
    r'(?:'
    r'\[[0-9;?]*[A-Za-z]'     # CSI e.g. \e[32m
    r'|\][^\x07\x1b]*(?:\x07|\x1b\\)'  # OSC \e]...\a
    r'|[()][AB012]'            # Charset designation
    r'|[DEGHMNOPQRSTVWXYZ\\^_`cbfnomlt=><78]'  # single-char seqs
    r'))'
    r'|\r',
    re.DOTALL,
)

def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub('', text)


def _windows_to_wsl_path(path: str) -> str:
    drive, tail = os.path.splitdrive(os.path.abspath(path))
    if not drive:
        return path.replace("\\", "/")
    normalized_tail = tail.replace("\\", "/")
    return f"/mnt/{drive[0].lower()}{normalized_tail}"


def _discover_shell(cwd: str) -> tuple[list[str], Optional[str], str, dict]:
    """Return (command, bootstrap_input, resolved_cwd, env).

    Always use non-interactive bash (--norc --noprofile) with TERM=dumb
    so Kali's colourised prompt / OSC title sequences are never emitted.
    """
    clean_env = {
        **os.environ,
        "TERM": "dumb",
        "NO_COLOR": "1",
        "COLORTERM": "",
        "PS1": "$ ",
        "PS2": "> ",
    }

    if os.name != "nt":
        shell = shutil.which("bash") or shutil.which("sh") or "/bin/sh"
        return [shell, "--norc", "--noprofile"], None, os.path.abspath(cwd), clean_env

    distro = os.getenv("EMMU_WSL_DISTRO", "").strip()
    wsl_bin = shutil.which("wsl.exe")
    if wsl_bin:
        try:
            raw = subprocess.check_output([wsl_bin, "-l", "-q"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            distros = [line.strip() for line in raw.splitlines() if line.strip()]
        except Exception:
            distros = []
        preferred = distro or next((item for item in distros if item.lower() in {"kali-linux", "kali"}), "")
        if preferred:
            wsl_path = _windows_to_wsl_path(cwd)
            bootstrap = (
                f"export TERM=dumb NO_COLOR=1 COLORTERM= PS1='$ ' PS2='> '\n"
                f"cd '{wsl_path}'\n"
            )
            return [wsl_bin, "-d", preferred, "bash", "--norc", "--noprofile"], bootstrap, wsl_path, clean_env

    shell = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"
    escaped_cwd = os.path.abspath(cwd).replace("'", "''")
    bootstrap = f"Set-Location -LiteralPath '{escaped_cwd}'\n"
    return [shell, "-NoLogo", "-NoExit", "-Command", "-"], bootstrap, os.path.abspath(cwd), clean_env


@dataclass
class TerminalSession:
    session_id: str
    target_id: str
    cwd: str
    log_path: str
    command: List[str]
    bootstrap: Optional[str] = None
    process: Optional[subprocess.Popen] = None
    buffer: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False
    started_at: float = field(default_factory=time.time)

    def append_output(self, text: str):
        if not text:
            return
        clean_text = _strip_ansi(text)
        if not clean_text:
            return
        with self.lock:
            self.buffer += clean_text
        with open(self.log_path, "a", encoding="utf-8", errors="ignore") as handle:
            handle.write(clean_text)
        for line in clean_text.splitlines():
            clean = line.strip()
            if clean:
                TARGET_MANAGER.append_log(self.target_id, f"[terminal:{self.session_id}] {clean}")

    def drain(self, offset: int = 0) -> dict:
        with self.lock:
            content = self.buffer
        safe_offset = max(0, min(int(offset or 0), len(content)))
        return {
            "output": content[safe_offset:],
            "offset": len(content),
            "closed": self.closed,
        }


class TargetWorkspaceTerminalManager:
    def __init__(self):
        self._sessions: Dict[str, TerminalSession] = {}
        self._lock = threading.Lock()

    def _get_session(self, session_id: str, target_id: Optional[str] = None) -> Optional[TerminalSession]:
        session = self._sessions.get(session_id)
        if not session:
            return None
        if target_id and session.target_id != target_id:
            return None
        return session

    def open_session(self, target_id: str, workspace_root: str) -> dict:
        os.makedirs(os.path.join(workspace_root, "terminal"), exist_ok=True)
        session_id = uuid.uuid4().hex[:12]
        log_path = os.path.join(workspace_root, "terminal", f"terminal-{session_id}.log")
        command, bootstrap, resolved_cwd, env = _discover_shell(workspace_root)
        session = TerminalSession(
            session_id=session_id,
            target_id=target_id,
            cwd=resolved_cwd,
            log_path=log_path,
            command=command,
            bootstrap=bootstrap,
        )
        process = subprocess.Popen(
            command,
            cwd=os.path.abspath(workspace_root),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="ignore",
            bufsize=1,
            env=env,
        )
        session.process = process
        with self._lock:
            self._sessions[session_id] = session
        threading.Thread(target=self._reader, args=(session,), daemon=True, name=f"terminal-reader-{session_id}").start()
        if bootstrap and process.stdin:
            process.stdin.write(bootstrap)
            process.stdin.flush()
        # Seed buffer with a ready message (no shell path echo)
        session.append_output(f"Connected to bash. Working dir: {resolved_cwd}\n")

        return {
            "session_id": session_id,
            "cwd": resolved_cwd,
            "shell": command[0],
            "log_path": log_path,
        }

    def _reader(self, session: TerminalSession):
        process = session.process
        if not process or not process.stdout:
            return
        try:
            for chunk in iter(process.stdout.readline, ""):
                session.append_output(chunk)
        finally:
            try:
                process.wait(timeout=1)
            except Exception:
                pass
            session.closed = True
            TARGET_MANAGER.flush_logs()

    def send_input(self, session_id: str, text: str, *, target_id: Optional[str] = None) -> bool:
        session = self._get_session(session_id, target_id=target_id)
        if not session or session.closed or not session.process or not session.process.stdin:
            return False
        session.process.stdin.write(text)
        session.process.stdin.flush()
        return True

    def poll_output(self, session_id: str, offset: int = 0, *, target_id: Optional[str] = None) -> Optional[dict]:
        session = self._get_session(session_id, target_id=target_id)
        if not session:
            return None
        return session.drain(offset=offset)

    def close_session(self, session_id: str, *, target_id: Optional[str] = None) -> bool:
        session = self._get_session(session_id, target_id=target_id)
        if not session:
            return False
        session.closed = True
        try:
            if session.process and session.process.poll() is None:
                session.process.terminate()
                try:
                    session.process.wait(timeout=3)
                except Exception:
                    session.process.kill()
        except Exception:
            pass
        with self._lock:
            self._sessions.pop(session_id, None)
        return True


TERMINAL_MANAGER = TargetWorkspaceTerminalManager()
