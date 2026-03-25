import glob
import os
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
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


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
            candidate = os.path.join(directory, name)
            if _is_executable(candidate):
                candidates.append(candidate)

    candidates = _dedupe(candidates)
    native_candidates = [path for path in candidates if not _is_windows_mount_path(path)]
    if native_candidates:
        return native_candidates[0]

    if allow_windows_mount_fallback and candidates:
        return candidates[0]

    return None
