import glob
import os
import subprocess
from typing import Iterable, Optional


def _dedupe(items: Iterable[str]) -> list[str]:
    seen = set()
    result = []
    for item in items:
        if not item or item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result


def _native_search_dirs() -> list[str]:
    home = os.path.expanduser("~")
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "")
        local_appdata = os.environ.get("LOCALAPPDATA", "")
        dirs = [
            os.path.join(home, ".local", "bin"),
            os.path.join(home, ".npm", "bin"),
            os.path.join(appdata, "npm"),
            os.path.join(home, "AppData", "Roaming", "npm"),
            os.path.join(home, "scoop", "shims"),
            os.path.join(local_appdata, "Programs"),
            os.path.join(os.environ.get("ProgramFiles", ""), "nodejs"),
            os.path.join(os.environ.get("ProgramFiles(x86)", ""), "nodejs"),
        ]
    else:
        dirs = [
            os.path.join(home, ".local", "bin"),
            os.path.join(home, ".npm", "bin"),
        ]
        dirs.extend(
            sorted(
                glob.glob(os.path.join(home, ".nvm", "versions", "node", "*", "bin")),
                reverse=True,
            )
        )
        dirs.extend(
            [
                "/usr/local/bin",
                "/usr/bin",
                "/bin",
            ]
        )
    return _dedupe(dirs)


def _path_entries(env: Optional[dict] = None) -> list[str]:
    active_env = env or os.environ
    current_path = active_env.get("PATH", "")
    return _dedupe(current_path.split(os.pathsep))


def _is_executable(path: str) -> bool:
    if not path or not os.path.isfile(path):
        return False
    if os.name != "nt":
        return os.access(path, os.X_OK)
    _, ext = os.path.splitext(path)
    pathext = {item.lower() for item in os.environ.get("PATHEXT", ".EXE;.CMD;.BAT;.PS1").split(";") if item}
    return not ext or ext.lower() in pathext or os.access(path, os.X_OK)


def _candidate_binary_names(name: str) -> list[str]:
    if os.name != "nt":
        return [name]
    root, ext = os.path.splitext(name)
    if ext:
        return [name]
    return [name, f"{name}.cmd", f"{name}.exe", f"{name}.bat", f"{name}.ps1"]


def _is_windows_mount_path(path: str) -> bool:
    normalized = (path or "").replace("\\", "/").lower()
    return normalized.startswith("/mnt/")


def build_cli_env(extra_env: Optional[dict] = None) -> dict:
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join(_dedupe(_native_search_dirs() + _path_entries(env)))
    if extra_env:
        env.update(extra_env)
    return env


def resolve_cli_binary(
    names: list[str],
    env_var: Optional[str] = None,
    *,
    allow_windows_mount_fallback: bool = False,
    env: Optional[dict] = None,
) -> Optional[str]:
    active_env = env or os.environ

    override = active_env.get(env_var or "", "").strip() if env_var else ""
    if override and _is_executable(override):
        return override

    candidates = []
    for directory in _dedupe(_native_search_dirs() + _path_entries(active_env)):
        for name in names:
            for candidate_name in _candidate_binary_names(name):
                candidate = os.path.join(directory, candidate_name)
                if _is_executable(candidate):
                    candidates.append(candidate)

    candidates = _dedupe(candidates)
    native_candidates = [path for path in candidates if not _is_windows_mount_path(path)]
    if native_candidates:
        return native_candidates[0]

    if allow_windows_mount_fallback and candidates:
        return candidates[0]

    return None


def install_npm_package(package_name: str, env: Optional[dict] = None) -> tuple[bool, str]:
    active_env = build_cli_env(env)
    npm_bin = resolve_cli_binary(["npm"], env_var="NPM_BIN", allow_windows_mount_fallback=True, env=active_env)
    if not npm_bin:
        return False, "npm is not available for bridge bootstrap."

    command = [npm_bin, "install", "-g", package_name]
    try:
        completed = subprocess.run(
            command,
            env=active_env,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except Exception as exc:
        return False, str(exc)

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        return False, detail or f"npm exited with code {completed.returncode}"
    return True, (completed.stdout or completed.stderr or "npm install completed").strip()
