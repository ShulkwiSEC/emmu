from __future__ import annotations

from typing import Any, Dict, Iterable, Optional


DEFAULT_TARGET_CONFIG: Dict[str, Any] = {
    "workflow_mode": "standard",
    "allowed_agent_ids": [],
    "allowed_bridge_ids": [],
    "allowed_agent_ids_explicit": False,
    "allowed_bridge_ids_explicit": False,
    "discord_main_reports_channel": "",
    "discord_logs_channel": "",
    "operator_notes": "",
    "mobile_ai_enabled": False,
    "mobile_ai_lab_profile": "usb_device",
    "mobile_ai_overlay_mode": "side_timeline",
    "mobile_ai_runtime_base": "wsl2_linux",
    "mobile_ai_device_serial": "",
}

_WORKFLOW_MODES = {"standard", "collaborative_swarm", "single_bridge", "emmuaterasu"}
_MOBILE_LAB_PROFILES = {"redroid", "usb_device", "android-emulator-frida"}
_MOBILE_OVERLAY_MODES = {"side_timeline", "on_frame_overlay", "both"}
_MOBILE_RUNTIME_BASES = {"wsl2_linux", "windows_wsl2", "host_agnostic"}


def _normalize_string_list(values: Optional[Iterable[Any]]) -> list[str]:
    seen = set()
    result: list[str] = []
    for raw in values or []:
        clean = str(raw or "").strip()
        if not clean or clean in seen:
            continue
        seen.add(clean)
        result.append(clean)
    return result


def normalize_target_config(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    data = dict(DEFAULT_TARGET_CONFIG)
    if isinstance(raw, dict):
        data.update(raw)

    workflow_mode = str(data.get("workflow_mode") or "standard").strip().lower()
    data["workflow_mode"] = workflow_mode if workflow_mode in _WORKFLOW_MODES else "standard"
    data["allowed_agent_ids"] = _normalize_string_list(data.get("allowed_agent_ids"))
    data["allowed_bridge_ids"] = _normalize_string_list(data.get("allowed_bridge_ids"))
    data["allowed_agent_ids_explicit"] = bool(data.get("allowed_agent_ids_explicit", False))
    data["allowed_bridge_ids_explicit"] = bool(data.get("allowed_bridge_ids_explicit", False))
    data["discord_main_reports_channel"] = str(data.get("discord_main_reports_channel") or "").strip()
    data["discord_logs_channel"] = str(data.get("discord_logs_channel") or "").strip()
    data["operator_notes"] = str(data.get("operator_notes") or "")
    data["mobile_ai_enabled"] = bool(data.get("mobile_ai_enabled", False))

    lab_profile = str(data.get("mobile_ai_lab_profile") or "usb_device").strip().lower()
    data["mobile_ai_lab_profile"] = (
        lab_profile if lab_profile in _MOBILE_LAB_PROFILES else "usb_device"
    )

    overlay_mode = str(data.get("mobile_ai_overlay_mode") or "side_timeline").strip().lower()
    data["mobile_ai_overlay_mode"] = (
        overlay_mode if overlay_mode in _MOBILE_OVERLAY_MODES else "side_timeline"
    )

    runtime_base = str(data.get("mobile_ai_runtime_base") or "wsl2_linux").strip().lower()
    data["mobile_ai_runtime_base"] = (
        runtime_base if runtime_base in _MOBILE_RUNTIME_BASES else "wsl2_linux"
    )
    data["mobile_ai_device_serial"] = str(data.get("mobile_ai_device_serial") or "").strip()
    return data
