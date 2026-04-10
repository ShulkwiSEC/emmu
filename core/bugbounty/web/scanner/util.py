import asyncio
import logging
import os
import shlex
import sys
from typing import List, Optional, Sequence

try:
    import psutil
except ImportError:
    psutil = None

logger = logging.getLogger(__name__)


def build_cross_platform_command(parts: Sequence[str], go_paths: str = "") -> List[str]:
    """Wrap Linux-native tooling for Windows hosts through WSL."""
    normalized = [str(part) for part in parts]
    if sys.platform != "win32":
        return normalized

    prefix = f"export PATH=$PATH:{go_paths}; " if go_paths else ""
    cmd_str = prefix + " ".join(shlex.quote(part) for part in normalized)
    return ["wsl", "bash", "-lc", cmd_str]

async def kill_process_tree(pid: int):
    """Forcefully kill a process and all its children."""
    if not psutil:
        # Fallback if psutil is missing
        try:
            if sys.platform == "win32":
                import subprocess
                subprocess.run(['taskkill', '/F', '/T', '/PID', str(pid)], capture_output=True)
            else:
                os.kill(pid, 9)
        except:
            pass
        return

    try:
        parent = psutil.Process(pid)
        children = parent.children(recursive=True)
        for child in children:
            try:
                child.kill()
            except psutil.NoSuchProcess:
                pass
        parent.kill()
    except psutil.NoSuchProcess:
        pass
    except Exception as e:
        logger.error(f"Error killing process tree for PID {pid}: {e}")

async def run_subprocess(
    cmd: List[str],
    target_id: str,
    workspace: str,
    tm,
    step_name: Optional[str] = None,
    timeout: int = 300,
    go_paths: str = ""
) -> str:
    """
    Unified robust subprocess runner with forceful termination and tree killing.
    Polls for pause/skip status aggressively.
    """
    from core.bugbounty.web.scanner.pipeline import ReconPipeline
    
    # 1. Pre-check pause
    while tm.is_paused(target_id):
        await asyncio.sleep(1.0)

    # 2. Semaphore gating
    sem = getattr(ReconPipeline, "_process_sem", None)
    if not sem and hasattr(ReconPipeline, "_instance"):
        sem = getattr(ReconPipeline._instance, "_process_sem", None)

    # 3. Log command
    cmd_str = " ".join(shlex.quote(str(p)) for p in cmd)
    tm.append_log(target_id, f"[$] {cmd_str}")

    async def _execute() -> str:
        env = {**os.environ, "TERM": "dumb", "NO_COLOR": "1"}
        if sys.platform != "win32" and go_paths:
            env["PATH"] = f"{env.get('PATH', '')}:{go_paths}"

        try:
            # Use subprocess constants directly
            import subprocess
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
                cwd=workspace
            )
            
            pid = proc.pid
            
            async def _poll_and_communicate():
                comm_task = asyncio.create_task(proc.communicate())
                while not comm_task.done():
                    # Wait for 0.5s chunks to check for skip/pause
                    done, pending = await asyncio.wait([comm_task], timeout=0.5)
                    if not comm_task.done():
                        # Forceful Skip Check
                        if step_name and tm.is_step_skipped(target_id, step_name):
                            comm_task.cancel()
                            await kill_process_tree(pid)
                            tm.append_log(target_id, f"    [⏩] FORCE TERMINATED '{step_name}' (Skipped by user)")
                            return b"", b""
                
                return await comm_task

            try:
                result = await asyncio.wait_for(_poll_and_communicate(), timeout=timeout)
                stdout, _ = result
                return stdout.decode(errors="ignore") if stdout else ""
            
            except asyncio.CancelledError:
                await kill_process_tree(pid)
                # No await proc.wait() here to avoid deadlocks if tree-kill succeeded
                raise
                
            except asyncio.TimeoutError:
                await kill_process_tree(pid)
                tm.append_log(target_id, f"    [!] TIMEOUT: {cmd[0]} (Killed)")
                return ""
                
        except Exception as e:
            tm.append_log(target_id, f"    [!] Execution Error: {e}")
            return ""

    if sem:
        async with sem:
            return await _execute()
    else:
        return await _execute()
