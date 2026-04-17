import json
import os
import subprocess
from typing import Any, Dict, List

from core.emmuOEC.manager import ANALYSIS_MANAGER


def run_semgrep_on_path(path: str, timeout: int = 60) -> Dict[str, Any]:
    """Attempt to run semgrep on `path` and return parsed results.

    Falls back to a lightweight file-discovery map if semgrep is unavailable.
    """
    if not os.path.exists(path):
        return {"ok": False, "error": "path not found", "results": []}

    semgrep_cmd = ["semgrep", "--json", "--config", "auto", path]
    try:
        proc = subprocess.run(semgrep_cmd, capture_output=True, text=True, check=False, timeout=timeout)
    except FileNotFoundError:
        # semgrep not installed; fallback
        return _fallback_source_map(path)
    except Exception as exc:
        return {"ok": False, "error": str(exc), "results": []}

    out = proc.stdout or proc.stderr or ""
    try:
        payload = json.loads(out)
        findings: List[Dict[str, Any]] = []
        for res in payload.get("results", []):
            findings.append(
                {
                    "path": res.get("path") or res.get("extra", {}).get("metadata", {}).get("path", ""),
                    "check_id": res.get("check_id") or res.get("rule_id") or "",
                    "message": res.get("extra", {}).get("message", "") if isinstance(res.get("extra"), dict) else res.get("msg", ""),
                    "severity": res.get("extra", {}).get("severity", "") if isinstance(res.get("extra"), dict) else "",
                }
            )
        return {"ok": True, "results": findings}
    except Exception:
        # If semgrep produced non-json output, fallback
        return _fallback_source_map(path)


def _fallback_source_map(path: str, limit: int = 400) -> Dict[str, Any]:
    entries: List[Dict[str, Any]] = []
    exts = {".py", ".js", ".ts", ".go", ".java", ".rs", ".html", ".json", ".yml", ".yaml"}
    for dirpath, _, filenames in os.walk(path):
        for fname in filenames:
            if len(entries) >= limit:
                break
            _, ext = os.path.splitext(fname)
            if ext.lower() in exts:
                rel = os.path.relpath(os.path.join(dirpath, fname), path).replace("\\", "/")
                entries.append({"path": rel, "sample": "", "note": "discovered"})
        if len(entries) >= limit:
            break
    return {"ok": False, "error": "semgrep-unavailable", "results": entries}


def remember_fact(campaign_id: str, title: str, content: str, **kwargs) -> Dict[str, Any]:
    return ANALYSIS_MANAGER.remember_fact(campaign_id, title, content, **kwargs) or {}


def remember_hypothesis(campaign_id: str, title: str, content: str, **kwargs) -> Dict[str, Any]:
    return ANALYSIS_MANAGER.remember_hypothesis(campaign_id, title, content, **kwargs) or {}


def remember_dead_end(campaign_id: str, title: str, content: str, **kwargs) -> Dict[str, Any]:
    return ANALYSIS_MANAGER.remember_dead_end(campaign_id, title, content, **kwargs) or {}


def link_entities(
    campaign_id: str,
    source_item_id: int,
    target_item_id: int,
    relation: str,
    metadata: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    return (
        ANALYSIS_MANAGER.add_memory_edge(
            campaign_id,
            source_item_id=source_item_id,
            target_item_id=target_item_id,
            relation=relation,
            metadata=metadata,
        )
        or {}
    )


def search_memory(campaign_id: str, query: str, limit: int = 12) -> List[Dict[str, Any]]:
    return ANALYSIS_MANAGER.search_memory(campaign_id, query, limit=limit)


def get_memory_context(campaign_id: str, phase: str = "", limit: int = 16) -> str:
    return ANALYSIS_MANAGER.get_memory_context(campaign_id, phase=phase, limit=limit)


async def deep_analyze_finding(campaign_id: str, campaign: Dict[str, Any], finding: Dict[str, Any]) -> None:
    """Wrapper to trigger the multi-agent swarm for a specific finding."""
    from core.emmuOEC.pipeline import ANALYSIS_PIPELINE
    await ANALYSIS_PIPELINE._deep_analyze_finding(campaign_id, campaign, finding)
