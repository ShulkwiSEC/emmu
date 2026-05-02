from __future__ import annotations

import hashlib
import json
import logging
import os
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from core.bugbounty.target_config import normalize_target_config
from core.bugbounty.targets import TARGET_MANAGER
from core.core.config import Config

logger = logging.getLogger(__name__)


def _now() -> float:
    return time.time()


def _safe_rel(path: str, root: str) -> str:
    try:
        return os.path.relpath(path, root).replace("\\", "/")
    except Exception:
        return path.replace("\\", "/")


@dataclass(frozen=True)
class MobileLabPaths:
    root: str
    logs: str
    artifacts: str
    scripts: str
    redroid_data: str
    session_file: str


@dataclass(frozen=True)
class MobileAdbDevice:
    serial: str
    state: str
    model: str
    device: str
    product: str
    transport_id: str

    @property
    def label(self) -> str:
        primary = self.model or self.device or self.product or self.serial
        suffix = f" [{self.state}]" if self.state and self.state != "device" else ""
        return f"{primary} ({self.serial}){suffix}"

    def to_dict(self) -> Dict[str, str]:
        return {
            "serial": self.serial,
            "state": self.state,
            "model": self.model,
            "device": self.device,
            "product": self.product,
            "transport_id": self.transport_id,
            "label": self.label,
        }


class MobileLabRuntimeManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()

    def _workspace_root(self, target_id: str) -> str:
        root = TARGET_MANAGER.get_workspace_root(target_id)
        os.makedirs(root, exist_ok=True)
        return root

    def _paths(self, target_id: str) -> MobileLabPaths:
        root = os.path.join(self._workspace_root(target_id), "lab")
        logs = os.path.join(root, "logs")
        artifacts = os.path.join(root, "artifacts")
        scripts = os.path.join(root, "scripts")
        redroid_data = os.path.join(root, "redroid-data")
        for path in (logs, artifacts, scripts, redroid_data):
            os.makedirs(path, exist_ok=True)
        return MobileLabPaths(
            root=root,
            logs=logs,
            artifacts=artifacts,
            scripts=scripts,
            redroid_data=redroid_data,
            session_file=os.path.join(root, "session.json"),
        )

    def _port_for(self, target_id: str, base: int) -> int:
        digest = hashlib.sha1(target_id.encode("utf-8")).hexdigest()
        return int(base) + (int(digest[:4], 16) % 1000)

    def _container_name(self, target_id: str) -> str:
        return f"emmu-mobile-lab-{target_id[:8]}"

    def _agent_container_name(self, target_id: str) -> str:
        return f"{self._container_name(target_id)}-agent"

    def _run(
        self,
        command: List[str],
        *,
        cwd: Optional[str] = None,
        timeout: Optional[int] = None,
        text: bool = True,
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            command,
            capture_output=True,
            text=text,
            check=False,
            cwd=cwd,
            timeout=timeout,
        )

    def _append_runtime_log(self, target_id: str, message: str, *, mirror_target: bool = True) -> None:
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        paths = self._paths(target_id)
        line = f"{timestamp} {message}\n"
        try:
            with open(os.path.join(paths.logs, "runtime.log"), "a", encoding="utf-8") as handle:
                handle.write(line)
        except Exception:
            logger.exception("Failed to append runtime log for %s", target_id)
        if mirror_target:
            TARGET_MANAGER.append_log(target_id, f"[mobile-ai][runtime] {message}")
            TARGET_MANAGER.flush_logs()

    def _docker_available(self) -> tuple[bool, str]:
        try:
            result = self._run(
                ["docker", "version", "--format", "{{.Server.Version}}"],
                timeout=15,
            )
        except FileNotFoundError:
            return False, "docker executable not found"
        if result.returncode != 0:
            return False, (result.stderr or result.stdout or "docker unavailable").strip()
        return True, (result.stdout or "").strip()

    def _adb_available(self) -> tuple[bool, str]:
        try:
            result = self._run(["adb", "version"], timeout=15)
        except FileNotFoundError:
            return False, "adb executable not found"
        if result.returncode != 0:
            return False, (result.stderr or result.stdout or "adb unavailable").strip()
        first_line = ((result.stdout or "").strip().splitlines() or ["adb available"])[0]
        return True, first_line

    def _emit_event(
        self,
        target_id: str,
        *,
        title: str,
        summary: str,
        tooltip: str = "",
        severity: str = "info",
        tool: str = "",
        current_action: str = "",
        artifact_path: str = "",
    ) -> None:
        event = {
            "id": f"mobile-ai-{int(_now() * 1000)}",
            "timestamp": _now(),
            "title": str(title or "").strip() or "Mobile AI event",
            "summary": str(summary or "").strip(),
            "tooltip": str(tooltip or summary or "").strip(),
            "severity": str(severity or "info").strip().lower(),
            "tool": str(tool or "").strip(),
            "current_action": str(current_action or "").strip(),
            "artifact_path": str(artifact_path or "").strip(),
        }
        TARGET_MANAGER.append_mobile_ai_event(target_id, event)
        TARGET_MANAGER.append_log(target_id, f"[mobile-ai] {event['title']} :: {event['summary']}")
        TARGET_MANAGER.flush_logs()
        self._append_runtime_log(
            target_id,
            f"event title={event['title']} tool={event['tool'] or '-'} action={event['current_action'] or '-'} summary={event['summary']}",
            mirror_target=False,
        )

    def _write_session(self, paths: MobileLabPaths, payload: Dict[str, Any]) -> None:
        with open(paths.session_file, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)

    def _current_runtime(self, target_id: str) -> Dict[str, Any]:
        target = TARGET_MANAGER.get_target(target_id) or {}
        runtime = target.get("mobile_ai_runtime") or {}
        if not isinstance(runtime, dict):
            runtime = {}
        return runtime

    def _runtime_transport(self, runtime: Dict[str, Any]) -> str:
        transport = str(runtime.get("transport") or "").strip().lower()
        if transport:
            return transport
        if runtime.get("emulator_container") and runtime.get("novnc_port"):
            return "docker_exec_adb"
        return "host_adb"

    def _parse_adb_devices(self, output: str) -> List[MobileAdbDevice]:
        devices: List[MobileAdbDevice] = []
        for raw_line in (output or "").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("List of devices attached"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            serial = parts[0]
            state = parts[1]
            meta: Dict[str, str] = {}
            for token in parts[2:]:
                if ":" in token:
                    key, value = token.split(":", 1)
                    meta[key] = value
            devices.append(
                MobileAdbDevice(
                    serial=serial,
                    state=state,
                    model=meta.get("model", ""),
                    device=meta.get("device", ""),
                    product=meta.get("product", ""),
                    transport_id=meta.get("transport_id", ""),
                )
            )
        return devices

    def list_available_devices(self) -> List[Dict[str, str]]:
        ok, _ = self._adb_available()
        if not ok:
            return []
        result = self._run(["adb", "devices", "-l"], timeout=20) or None
        if result.returncode != 0:
            return []
        return [device.to_dict() for device in self._parse_adb_devices(result.stdout or "")]

    def _adb_devices_output(self) -> str:
        ok, _ = self._adb_available()
        if not ok:
            return "adb unavailable"
        result = self._run(["adb", "devices", "-l"], timeout=20) or None
        return (result.stdout or result.stderr or "").strip() or "adb devices returned no output"

    def _docker_logs_tail(self, container: str, *, lines: int = 120) -> str:
        if not container:
            return ""
        result = self._run(["docker", "logs", "--tail", str(lines), container], timeout=30)
        return ((result.stdout or "") + (("\n" + result.stderr) if result.stderr else "")).strip()

    def _disconnect_offline_loopbacks(self, target_id: str) -> None:
        devices = self._parse_adb_devices(self._adb_devices_output())
        for device in devices:
            if device.serial.startswith("127.0.0.1:") and device.state == "offline":
                self._append_runtime_log(target_id, f"disconnecting stale offline adb endpoint {device.serial}")
                self._run(["adb", "disconnect", device.serial], timeout=20)

    def click_by_selector(
        self,
        target_id: str,
        text: str = None,
        resource_id: str = None,
        class_name: str = None,
        description: str = None,
        index: int = 0,
        timeout: float = 10.0,
    ) -> Dict[str, Any]:
        start_time = time.time()
        while time.time() - start_time < timeout:
            elements = self.list_elements(target_id)
            matches = []
            for el in elements:
                is_match = True
                if text and el.get("text") != text: is_match = False
                if resource_id and el.get("identifier") != resource_id: is_match = False
                if class_name and el.get("type") != class_name: is_match = False
                if description and el.get("label") != description: is_match = False
                
                if is_match:
                    matches.append(el)
            
            if matches and index < len(matches):
                el = matches[index]
                cx = el["rect"]["x"] + el["rect"]["width"] // 2
                cy = el["rect"]["y"] + el["rect"]["height"] // 2
                return self.run_adb(target_id, f"shell input tap {cx} {cy}")
            
            time.sleep(1.0)
            
        return {"ok": False, "error": f"Element not found within {timeout}s"}

    def drag(self, target_id: str, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 500) -> Dict[str, Any]:
        return self.run_adb(target_id, f"shell input swipe {x1} {y1} {x2} {y2} {duration_ms}")

    def wait_for_element(
        self,
        target_id: str,
        text: str = None,
        resource_id: str = None,
        class_name: str = None,
        description: str = None,
        timeout: float = 15.0,
    ) -> Dict[str, Any]:
        start_time = time.time()
        while time.time() - start_time < timeout:
            elements = self.list_elements(target_id)
            for el in elements:
                is_match = True
                if text and el.get("text") != text: is_match = False
                if resource_id and el.get("identifier") != resource_id: is_match = False
                if class_name and el.get("type") != class_name: is_match = False
                if description and el.get("label") != description: is_match = False
                
                if is_match:
                    return {"ok": True, "element": el}
            
            time.sleep(1.0)
            
        return {"ok": False, "error": f"Element not found within {timeout}s"}

    def open_notification(self, target_id: str) -> Dict[str, Any]:
        return self.run_adb(target_id, "shell cmd statusbar expand-notifications")

    def shell(self, target_id: str, command: str) -> Dict[str, Any]:
        return self.run_adb(target_id, f"shell {command}")

    def _host_adb(
        self,
        serial: str,
        args: List[str],
        *,
        timeout: Optional[int] = 180,
        text: bool = True,
    ) -> subprocess.CompletedProcess:
        command = ["adb", "-s", serial, *args]
        return self._run(command, timeout=timeout, text=text)

    def _get_screen_size_info(self, target_id: str) -> Dict[str, Any]:
        runtime = self._require_running(target_id)
        result = self.run_adb(target_id, "shell wm size")
        output = str(result.get("output") or "").strip()
        # Physical size: 1080x2400
        if "Physical size:" in output:
            size_str = output.split(":")[-1].strip()
            w, h = map(int, size_str.split("x"))
            return {"width": w, "height": h, "scale": 1.0}
        return {"width": 0, "height": 0, "scale": 1.0}

    def get_screen_size(self, target_id: str) -> Dict[str, Any]:
        return self._get_screen_size_info(target_id)

    def get_orientation(self, target_id: str) -> str:
        result = self.run_adb(target_id, "shell settings get system user_rotation")
        rotation = str(result.get("output") or "").strip()
        return "portrait" if rotation == "0" else "landscape"

    def set_orientation(self, target_id: str, orientation: str) -> Dict[str, Any]:
        value = "0" if orientation.lower() == "portrait" else "1"
        self.run_adb(target_id, "shell settings put system accelerometer_rotation 0")
        self.run_adb(target_id, f"shell content insert --uri content://settings/system --bind name:s:user_rotation --bind value:i:{value}")
        return {"ok": True, "orientation": orientation.lower()}

    def list_apps(self, target_id: str) -> List[Dict[str, str]]:
        result = self.run_adb(target_id, "shell cmd package query-activities -a android.intent.action.MAIN -c android.intent.category.LAUNCHER")
        apps = []
        for line in str(result.get("output") or "").splitlines():
            line = line.strip()
            if line.startswith("packageName="):
                pkg = line.split("=")[1]
                if pkg not in [a["packageName"] for a in apps]:
                    apps.append({"packageName": pkg, "appName": pkg})
        return apps

    def list_elements(self, target_id: str) -> List[Dict[str, Any]]:
        import xml.etree.ElementTree as ET
        
        # Capture UI dump
        paths = self._paths(target_id)
        dump_name = f"ui_dump_tmp.xml"
        remote = f"/data/local/tmp/{dump_name}"
        self.run_adb(target_id, f"shell uiautomator dump {shlex.quote(remote)}")
        result = self.run_adb(target_id, f"shell cat {shlex.quote(remote)}")
        xml_content = result.get("output") or ""
        
        if not xml_content.strip().startswith("<?xml"):
            start = xml_content.find("<?xml")
            if start != -1:
                xml_content = xml_content[start:]
            else:
                return []

        try:
            root = ET.fromstring(xml_content)
        except Exception:
            return []

        elements = []

        def traverse(node):
            attrib = node.attrib
            if any(attrib.get(k) for k in ("text", "content-desc", "resource-id")) or attrib.get("checkable") == "true":
                bounds = attrib.get("bounds", "[0,0][0,0]")
                # [left,top][right,bottom]
                import re
                match = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds)
                if match:
                    l, t, r, b = map(int, match.groups())
                    elements.append({
                        "type": attrib.get("class", "node"),
                        "text": attrib.get("text", ""),
                        "label": attrib.get("content-desc", ""),
                        "identifier": attrib.get("resource-id", ""),
                        "rect": {
                            "x": l,
                            "y": t,
                            "width": r - l,
                            "height": b - t
                        },
                        "focused": attrib.get("focused") == "true"
                    })
            for child in node:
                traverse(child)

        traverse(root)
        return elements

    def start_screen_recording(self, target_id: str, output_path: str = "", time_limit: int = 180) -> Dict[str, Any]:
        runtime = self._require_running(target_id)
        if not output_path:
            paths = self._paths(target_id)
            output_path = os.path.join(paths.artifacts, f"recording_{int(_now())}.mp4")
        
        # On Android, screenrecord is a blocking command, so we run it in background
        serial = runtime.get("adb_serial")
        remote_path = f"/data/local/tmp/recording_tmp.mp4"
        
        cmd = ["adb", "-s", serial, "shell", "screenrecord", "--time-limit", str(time_limit), remote_path]
        # We need to track this process to stop it later
        # For simplicity in this implementation, we'll just store the metadata
        TARGET_MANAGER.update_mobile_ai_runtime(target_id, {
            "recording_active": True,
            "recording_remote_path": remote_path,
            "recording_local_path": output_path
        })
        
        # Start the process
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        return {"ok": True, "output_path": output_path}

    def stop_screen_recording(self, target_id: str) -> Dict[str, Any]:
        runtime = self.get_status(target_id)
        if not runtime.get("recording_active"):
            return {"ok": False, "error": "No active recording found."}
        
        remote_path = runtime.get("recording_remote_path")
        local_path = runtime.get("recording_local_path")
        serial = runtime.get("adb_serial")
        
        # Kill screenrecord
        self.run_adb(target_id, "shell pkill -INT screenrecord")
        time.sleep(2) # Wait for it to finalize the file
        
        # Pull the file
        self._run(["adb", "-s", serial, "pull", remote_path, local_path], timeout=60)
        self.run_adb(target_id, f"shell rm {remote_path}")
        
        TARGET_MANAGER.update_mobile_ai_runtime(target_id, {
            "recording_active": False,
            "last_artifact": _safe_rel(local_path, self._workspace_root(target_id))
        })
        
        return {"ok": True, "artifact_path": local_path}

    def _docker_adb(
        self,
        runtime: Dict[str, Any],
        args: List[str],
        *,
        timeout: Optional[int] = 180,
        text: bool = True,
    ) -> subprocess.CompletedProcess:
        container = str(runtime.get("emulator_container") or "").strip()
        serial = str(runtime.get("adb_serial") or "emulator-5554").strip()
        adb_command = " ".join(["adb", "-s", shlex.quote(serial), *[shlex.quote(arg) for arg in args]])
        return self._run(
            ["docker", "exec", container, "sh", "-lc", adb_command],
            timeout=timeout,
            text=text,
        )

    def _run_adb_args(
        self,
        runtime: Dict[str, Any],
        args: List[str],
        *,
        timeout: Optional[int] = 180,
        text: bool = True,
    ) -> subprocess.CompletedProcess:
        serial = str(runtime.get("adb_serial") or "").strip()
        if not serial:
            raise RuntimeError("ADB serial is not available for this runtime.")
        if self._runtime_transport(runtime) == "docker_exec_adb":
            return self._docker_adb(runtime, args, timeout=timeout, text=text)
        return self._host_adb(serial, args, timeout=timeout, text=text)

    def _wait_for_adb_device(self, target_id: str, serial: str, *, timeout_s: int = 240) -> tuple[bool, str]:
        deadline = time.time() + timeout_s
        last_error = ""
        attempt = 0
        while time.time() < deadline:
            attempt += 1
            connect_result = self._run(["adb", "connect", serial], timeout=20)
            connect_output = (connect_result.stdout or connect_result.stderr or "").strip()
            if connect_result.returncode == 0:
                state_result = self._host_adb(serial, ["get-state"], timeout=20)
                state_output = (state_result.stdout or state_result.stderr or "").strip().lower()
                if state_result.returncode == 0 and "device" in state_output:
                    boot = self._host_adb(serial, ["shell", "getprop", "sys.boot_completed"], timeout=20)
                    boot_state = (boot.stdout or "").strip()
                    if boot.returncode == 0 and boot_state == "1":
                        return True, ""
                    last_error = "device connected but boot not completed yet"
                else:
                    last_error = state_output or "adb device not ready"
            else:
                last_error = connect_output or "adb connect failed"
            if attempt == 1 or attempt % 5 == 0:
                self._append_runtime_log(
                    target_id,
                    f"wait_for_adb attempt={attempt} serial={serial} connect={connect_output or '-'} state={last_error}",
                )
            time.sleep(2)
        return False, last_error or "timed out waiting for adb device"

    def _select_usb_device(self, config: Dict[str, Any]) -> Optional[MobileAdbDevice]:
        selected_serial = str(config.get("mobile_ai_device_serial") or "").strip()
        devices = [MobileAdbDevice(**{k: d.get(k, "") for k in ("serial", "state", "model", "device", "product", "transport_id")}) for d in self.list_available_devices()]
        if selected_serial:
            for device in devices:
                if device.serial == selected_serial:
                    return device
            return None
        for device in devices:
            if device.state == "device":
                return device
        return devices[0] if devices else None

    def _base_runtime_patch(
        self,
        target_id: str,
        config: Dict[str, Any],
        *,
        status: str,
        device_source: str,
        adb_serial: str,
        adb_host: str = "",
        adb_port: int = 0,
        novnc_port: int = 0,
        live_view_mode: str = "snapshot_poll",
        container: str = "",
        device_label: str = "",
        current_action: str = "",
        current_tool: str = "adb",
        error: str = "",
    ) -> Dict[str, Any]:
        return {
            "enabled": bool(config.get("mobile_ai_enabled")),
            "status": status,
            "lab_profile": config.get("mobile_ai_lab_profile", "usb_device"),
            "runtime_base": config.get("mobile_ai_runtime_base", "wsl2_linux"),
            "overlay_mode": config.get("mobile_ai_overlay_mode", "side_timeline"),
            "device_source": device_source,
            "device_label": device_label,
            "workspace_rel": "lab",
            "lab_id": container or adb_serial or target_id,
            "sandbox_id": container or adb_serial or target_id,
            "emulator_container": container,
            "agent_container": self._agent_container_name(target_id) if container else "",
            "adb_serial": adb_serial,
            "adb_host": adb_host,
            "adb_port": adb_port,
            "novnc_port": novnc_port,
            "vnc_path": "",
            "novnc_url": "",
            "live_view_mode": live_view_mode,
            "transport": "docker_exec_adb" if novnc_port else "host_adb",
            "current_action": current_action,
            "current_tool": current_tool,
            "last_artifact": "",
            "last_heartbeat": _now(),
            "started_at": _now(),
            "stopped_at": 0.0,
            "error": error,
        }

    def _set_runtime_error(
        self,
        target_id: str,
        config: Dict[str, Any],
        *,
        message: str,
        current_action: str,
        tool: str,
    ) -> Dict[str, Any]:
        runtime = self._base_runtime_patch(
            target_id,
            config,
            status="error",
            device_source=str(config.get("mobile_ai_lab_profile") or "usb_device"),
            adb_serial="",
            current_action=current_action,
            current_tool=tool,
            error=message,
        )
        TARGET_MANAGER.update_mobile_ai_runtime(target_id, runtime)
        self._append_runtime_log(target_id, f"runtime error tool={tool} action={current_action} detail={message}")
        self._emit_event(
            target_id,
            title="Lab unavailable",
            summary=message,
            tooltip=message,
            severity="error",
            tool=tool,
            current_action=current_action,
        )
        return runtime

    def _start_usb_device_lab(self, target_id: str, config: Dict[str, Any]) -> Dict[str, Any]:
        ok, adb_info = self._adb_available()
        if not ok:
            return self._set_runtime_error(
                target_id,
                config,
                message=adb_info,
                current_action="runtime-check",
                tool="adb",
            )

        self._disconnect_offline_loopbacks(target_id)
        self._append_runtime_log(
            target_id,
            f"usb runtime requested selected_serial={config.get('mobile_ai_device_serial') or '-'} adb={adb_info}",
        )
        self._append_runtime_log(target_id, f"adb devices snapshot:\n{self._adb_devices_output()}")
        device = self._select_usb_device(config)
        if not device:
            return self._set_runtime_error(
                target_id,
                config,
                message="No ADB devices are available. Plug in a phone and verify `adb devices -l` shows it.",
                current_action="device-discovery",
                tool="adb",
            )

        self._append_runtime_log(
            target_id,
            f"usb runtime selected device serial={device.serial} state={device.state} label={device.label}",
        )
        if device.state != "device":
            return self._set_runtime_error(
                target_id,
                config,
                message=f"ADB device {device.serial} is not ready. Current state: {device.state}",
                current_action="device-discovery",
                tool="adb",
            )

        runtime_patch = self._base_runtime_patch(
            target_id,
            config,
            status="running",
            device_source="usb_device",
            adb_serial=device.serial,
            device_label=device.label,
            live_view_mode="snapshot_poll",
            current_action="physical device attached",
        )
        TARGET_MANAGER.update_mobile_ai_runtime(target_id, runtime_patch)
        self._emit_event(
            target_id,
            title="USB device attached",
            summary=f"Using {device.label} for live mobile runtime actions.",
            tooltip=f"ADB detected: {adb_info}",
            tool="adb",
            current_action="attach-device",
        )
        return self.get_status(target_id)

    def _redroid_docker_flags(self) -> List[str]:
        flags: List[str] = []
        if os.path.exists("/dev/kvm"):
            flags.extend(["--device", "/dev/kvm"])
        return flags

    def _redroid_boot_args(self) -> List[str]:
        extra = str(Config.MOBILE_LAB_REDROID_ARGS or "").strip()
        if extra:
            return shlex.split(extra)
        return []

    def _start_redroid_lab(self, target_id: str, config: Dict[str, Any]) -> Dict[str, Any]:
        ok_docker, docker_info = self._docker_available()
        if not ok_docker:
            return self._set_runtime_error(
                target_id,
                config,
                message=docker_info,
                current_action="runtime-check",
                tool="docker",
            )
        ok_adb, adb_info = self._adb_available()
        if not ok_adb:
            return self._set_runtime_error(
                target_id,
                config,
                message=adb_info,
                current_action="runtime-check",
                tool="adb",
            )

        paths = self._paths(target_id)
        container = self._container_name(target_id)
        adb_port = self._port_for(target_id, Config.MOBILE_LAB_ADB_BASE_PORT)
        adb_serial = f"127.0.0.1:{adb_port}"
        image = Config.MOBILE_LAB_IMAGE
        self._disconnect_offline_loopbacks(target_id)
        self._append_runtime_log(
            target_id,
            f"redroid runtime requested image={image} adb_port={adb_port} timeout={Config.MOBILE_LAB_START_TIMEOUT}s pull_policy={Config.MOBILE_LAB_PULL_POLICY}",
        )
        self._append_runtime_log(target_id, f"adb devices snapshot before redroid start:\n{self._adb_devices_output()}")

        self._run(["docker", "rm", "-f", container], timeout=20)

        runtime_patch = self._base_runtime_patch(
            target_id,
            config,
            status="starting",
            device_source="redroid",
            adb_serial=adb_serial,
            adb_host="127.0.0.1",
            adb_port=adb_port,
            live_view_mode="snapshot_poll",
            container=container,
            device_label=f"redroid ({adb_serial})",
            current_action="starting redroid runtime",
            current_tool="docker",
        )
        TARGET_MANAGER.update_mobile_ai_runtime(target_id, runtime_patch)
        self._emit_event(
            target_id,
            title="Lab starting",
            summary=f"Launching redroid mobile runtime on ADB port {adb_port}.",
            tooltip=f"Docker: {docker_info}",
            tool="docker",
            current_action="start-lab",
        )

        command = [
            "docker",
            "run",
            "-d",
            "--rm",
            "--pull",
            str(Config.MOBILE_LAB_PULL_POLICY or "missing"),
            "--name",
            container,
            "--privileged",
            *self._redroid_docker_flags(),
            "-v",
            f"{paths.redroid_data.replace(os.sep, '/')}:/data",
            "-p",
            f"{adb_port}:5555",
            image,
            *self._redroid_boot_args(),
        ]
        self._append_runtime_log(target_id, f"docker run command: {' '.join(command)}")
        try:
            result = self._run(command, timeout=Config.MOBILE_LAB_START_TIMEOUT)
        except subprocess.TimeoutExpired:
            error = (
                "docker run timed out while starting redroid. "
                "This is commonly caused by the first image pull taking longer than the configured timeout."
            )
            self._append_runtime_log(target_id, error)
            TARGET_MANAGER.update_mobile_ai_runtime(
                target_id,
                {**runtime_patch, "status": "error", "error": error, "current_action": "start timed out"},
            )
            self._emit_event(
                target_id,
                title="Lab failed",
                summary=error,
                tooltip=error,
                severity="error",
                tool="docker",
                current_action="start-lab",
            )
            return self.get_status(target_id)

        if result.returncode != 0:
            error = (result.stderr or result.stdout or "docker run failed").strip()
            self._append_runtime_log(target_id, f"docker run failed: {error}")
            TARGET_MANAGER.update_mobile_ai_runtime(
                target_id,
                {**runtime_patch, "status": "error", "error": error, "current_action": "failed to start lab"},
            )
            self._emit_event(
                target_id,
                title="Lab failed",
                summary=error[:240],
                tooltip=error,
                severity="error",
                tool="docker",
                current_action="start-lab",
            )
            return self.get_status(target_id)

        ready, wait_error = self._wait_for_adb_device(target_id, adb_serial)
        if not ready:
            docker_tail = self._docker_logs_tail(container)
            adb_snapshot = self._adb_devices_output()
            self._append_runtime_log(target_id, f"adb wait failed serial={adb_serial} error={wait_error}")
            self._append_runtime_log(target_id, f"adb devices snapshot after redroid failure:\n{adb_snapshot}")
            if docker_tail:
                self._append_runtime_log(target_id, f"docker logs tail for {container}:\n{docker_tail}")
            TARGET_MANAGER.update_mobile_ai_runtime(
                target_id,
                {**runtime_patch, "status": "error", "error": wait_error, "current_action": "adb wait failed"},
            )
            self._emit_event(
                target_id,
                title="Lab failed",
                summary=wait_error[:240],
                tooltip=wait_error,
                severity="error",
                tool="adb",
                current_action="wait-for-device",
            )
            return self.get_status(target_id)

        runtime_patch.update(
            {
                "status": "running",
                "current_action": "redroid runtime ready",
                "current_tool": "adb",
                "last_heartbeat": _now(),
            }
        )
        TARGET_MANAGER.update_mobile_ai_runtime(target_id, runtime_patch)
        self._write_session(paths, runtime_patch)
        self._append_runtime_log(target_id, f"redroid runtime ready serial={adb_serial}")
        self._emit_event(
            target_id,
            title="Lab ready",
            summary="redroid runtime is ready. Live view is available through the dashboard preview channel.",
            tooltip=f"ADB serial: {adb_serial}",
            tool="adb",
            current_action="lab-ready",
        )
        return self.get_status(target_id)

    def _start_legacy_budtmo_lab(self, target_id: str, config: Dict[str, Any]) -> Dict[str, Any]:
        ok_docker, docker_info = self._docker_available()
        if not ok_docker:
            return self._set_runtime_error(
                target_id,
                config,
                message=docker_info,
                current_action="runtime-check",
                tool="docker",
            )
        paths = self._paths(target_id)
        novnc_port = self._port_for(target_id, Config.MOBILE_LAB_NOVNC_BASE_PORT)
        adb_port = self._port_for(target_id, Config.MOBILE_LAB_ADB_BASE_PORT)
        container = self._container_name(target_id)
        self._run(["docker", "rm", "-f", container], timeout=20)
        self._append_runtime_log(
            target_id,
            f"legacy runtime requested novnc_port={novnc_port} adb_port={adb_port} timeout={Config.MOBILE_LAB_START_TIMEOUT}s",
        )

        runtime_patch = self._base_runtime_patch(
            target_id,
            config,
            status="starting",
            device_source="android-emulator-frida",
            adb_serial="emulator-5554",
            adb_port=adb_port,
            novnc_port=novnc_port,
            live_view_mode="novnc_iframe",
            container=container,
            device_label=f"docker-android ({container})",
            current_action="starting legacy docker-android runtime",
            current_tool="docker",
        )
        runtime_patch["vnc_path"] = "/vnc.html?autoconnect=1&resize=scale&reconnect=1"
        TARGET_MANAGER.update_mobile_ai_runtime(target_id, runtime_patch)

        command = [
            "docker",
            "run",
            "-d",
            "--rm",
            "--pull",
            str(Config.MOBILE_LAB_PULL_POLICY or "missing"),
            "--name",
            container,
            "--privileged",
            "-p",
            f"{novnc_port}:6080",
            "-p",
            f"{adb_port}:5555",
            "-e",
            "WEB_VNC=true",
            "-e",
            "EMULATOR_DEVICE=Samsung Galaxy S10",
            "-v",
            f"{paths.root.replace(os.sep, '/')}:/root/emmu-lab",
            "budtmo/docker-android:emulator_11.0",
        ]
        try:
            result = self._run(command, timeout=Config.MOBILE_LAB_START_TIMEOUT)
        except subprocess.TimeoutExpired:
            error = "docker run timed out while starting the legacy docker-android image."
            self._append_runtime_log(target_id, error)
            TARGET_MANAGER.update_mobile_ai_runtime(
                target_id,
                {**runtime_patch, "status": "error", "error": error, "current_action": "start timed out"},
            )
            return self.get_status(target_id)
        if result.returncode != 0:
            error = (result.stderr or result.stdout or "docker run failed").strip()
            self._append_runtime_log(target_id, f"legacy docker run failed: {error}")
            TARGET_MANAGER.update_mobile_ai_runtime(
                target_id,
                {**runtime_patch, "status": "error", "error": error, "current_action": "failed to start lab"},
            )
            return self.get_status(target_id)

        runtime_patch.update(
            {
                "status": "running",
                "current_action": "legacy lab ready",
                "last_heartbeat": _now(),
            }
        )
        TARGET_MANAGER.update_mobile_ai_runtime(target_id, runtime_patch)
        self._emit_event(
            target_id,
            title="Lab ready",
            summary="Legacy docker-android runtime is ready.",
            tooltip=f"Docker: {docker_info}",
            tool="docker",
            current_action="lab-ready",
        )
        return self.get_status(target_id)

    def get_status(self, target_id: str) -> Dict[str, Any]:
        runtime = self._current_runtime(target_id)
        if not runtime:
            return runtime

        device_source = str(runtime.get("device_source") or "").strip().lower()
        container = str(runtime.get("emulator_container") or "").strip()
        serial = str(runtime.get("adb_serial") or "").strip()

        if device_source == "usb_device" and serial and runtime.get("status") == "running":
            result = self._host_adb(serial, ["get-state"], timeout=15)
            state = (result.stdout or result.stderr or "").strip().lower()
            if result.returncode != 0 or "device" not in state:
                runtime = {
                    **runtime,
                    "status": "stopped",
                    "error": f"ADB device is no longer available: {serial}",
                    "last_heartbeat": _now(),
                }
                TARGET_MANAGER.update_mobile_ai_runtime(target_id, runtime)
            return runtime

        if container:
            try:
                result = self._run(["docker", "inspect", "-f", "{{.State.Running}}", container], timeout=15)
            except FileNotFoundError:
                return runtime
            is_running = result.returncode == 0 and "true" in (result.stdout or "").lower()
            if runtime.get("status") == "running" and not is_running:
                runtime = {
                    **runtime,
                    "status": "stopped",
                    "error": "Container is no longer running.",
                    "last_heartbeat": _now(),
                }
                TARGET_MANAGER.update_mobile_ai_runtime(target_id, runtime)
        return runtime

    def start_lab(self, target_id: str) -> Dict[str, Any]:
        with self._lock:
            target = TARGET_MANAGER.get_target(target_id)
            if not target or target.get("target_type") != "mobile":
                raise ValueError(f"Target {target_id} is not a mobile target.")
            config = normalize_target_config(target.get("config") or {})
            self._append_runtime_log(
                target_id,
                "start_lab requested "
                f"profile={config.get('mobile_ai_lab_profile')} "
                f"device_serial={config.get('mobile_ai_device_serial') or '-'} "
                f"runtime_base={config.get('mobile_ai_runtime_base')} "
                f"overlay={config.get('mobile_ai_overlay_mode')}",
            )
            runtime = self.get_status(target_id)
            if runtime.get("status") == "running":
                self._append_runtime_log(target_id, "start_lab skipped because runtime is already running")
                return runtime

            profile = str(config.get("mobile_ai_lab_profile") or "usb_device").strip().lower()
            if str(config.get("mobile_ai_device_serial") or "").strip() and profile == "redroid":
                self._append_runtime_log(
                    target_id,
                    "device serial is set while profile=redroid; switching runtime to usb_device automatically",
                )
                profile = "usb_device"
            if profile == "usb_device":
                return self._start_usb_device_lab(target_id, config)
            if profile == "android-emulator-frida":
                return self._start_legacy_budtmo_lab(target_id, config)
            return self._start_redroid_lab(target_id, config)

    def stop_lab(self, target_id: str) -> Dict[str, Any]:
        with self._lock:
            runtime = self._current_runtime(target_id)
            device_source = str(runtime.get("device_source") or "").strip().lower()
            container = str(runtime.get("emulator_container") or "").strip()
            serial = str(runtime.get("adb_serial") or "").strip()
            self._append_runtime_log(target_id, f"stop_lab requested device_source={device_source or '-'} serial={serial or '-'} container={container or '-'}")

            if container:
                self._run(["docker", "rm", "-f", container], timeout=30)
            if device_source == "redroid" and serial:
                self._run(["adb", "disconnect", serial], timeout=20)

            patch = {
                **runtime,
                "status": "stopped",
                "current_action": "lab stopped",
                "last_heartbeat": _now(),
                "stopped_at": _now(),
            }
            TARGET_MANAGER.update_mobile_ai_runtime(target_id, patch)
            self._emit_event(
                target_id,
                title="Lab stopped",
                summary="Mobile runtime was stopped.",
                tool="docker" if container else "adb",
                current_action="stop-lab",
            )
            return self.get_status(target_id)

    def restart_lab(self, target_id: str) -> Dict[str, Any]:
        self.stop_lab(target_id)
        return self.start_lab(target_id)

    def _require_running(self, target_id: str) -> Dict[str, Any]:
        runtime = self.get_status(target_id)
        if runtime.get("status") != "running":
            raise RuntimeError("Mobile lab is not running for this target.")
        return runtime

    def run_adb(self, target_id: str, command: str) -> Dict[str, Any]:
        runtime = self._require_running(target_id)
        args = shlex.split(command or "")
        if not args:
            raise ValueError("ADB command is required.")
        result = self._run_adb_args(runtime, args)
        output = (result.stdout or "") + (("\n" + result.stderr) if result.stderr else "")
        summary = (output.strip().splitlines() or ["ADB command executed"])[0][:220]
        self._emit_event(
            target_id,
            title="ADB command",
            summary=summary,
            tooltip=output[:1200] or command,
            tool="adb",
            current_action=command,
        )
        TARGET_MANAGER.update_mobile_ai_runtime(
            target_id,
            {
                "current_action": command,
                "current_tool": "adb",
                "last_heartbeat": _now(),
                "error": "" if result.returncode == 0 else summary,
            },
        )
        return {
            "ok": result.returncode == 0,
            "returncode": result.returncode,
            "command": f"adb -s {runtime.get('adb_serial')} {command}".strip(),
            "output": output.strip(),
        }

    def describe_target_app(self, target_id: str, package_name: str, apk_path: str = "") -> Dict[str, Any]:
        runtime = self.get_status(target_id)
        serial = str(runtime.get("adb_serial") or "").strip()
        info: Dict[str, Any] = {
            "package_name": package_name,
            "adb_serial": serial,
            "apk_path": apk_path,
            "runtime_status": str(runtime.get("status") or ""),
            "installed": False,
            "device_package_path": "",
            "pm_path_output": "",
            "suggestion": "",
        }
        if runtime.get("status") != "running" or not package_name:
            info["suggestion"] = "Start the mobile lab and verify package state before runtime actions."
            return info

        result = self.run_adb(target_id, f"shell pm path {shlex.quote(package_name)}")
        output = str(result.get("output") or "").strip()
        info["pm_path_output"] = output
        if result.get("ok") and "package:" in output:
            package_line = next((line for line in output.splitlines() if line.startswith("package:")), "")
            info["installed"] = True
            info["device_package_path"] = package_line.replace("package:", "", 1).strip()
            info["suggestion"] = "Target package is installed. You can launch, force-stop, clear data, or attach Frida now."
        elif apk_path and os.path.isfile(apk_path):
            info["suggestion"] = "Target package is not installed yet. Install the APK before launch or Frida attach."
        else:
            info["suggestion"] = "Target package is not installed and no APK path is currently available."
        return info

    def _capture_screencap_bytes(self, target_id: str) -> bytes:
        runtime = self._require_running(target_id)
        result = self._run_adb_args(runtime, ["exec-out", "screencap", "-p"], timeout=180, text=False)
        if result.returncode != 0:
            stderr = (result.stderr or b"").decode("utf-8", errors="ignore")
            raise RuntimeError(stderr or "screencap failed")
        return bytes(result.stdout or b"")

    def capture_live_preview(self, target_id: str) -> bytes:
        content = self._capture_screencap_bytes(target_id)
        TARGET_MANAGER.update_mobile_ai_runtime(
            target_id,
            {
                "last_heartbeat": _now(),
            },
        )
        return content

    def _write_screenshot_artifact(self, target_id: str, *, emit_event: bool) -> Dict[str, Any]:
        paths = self._paths(target_id)
        filename = f"screenshot_{int(_now())}.png"
        output_path = os.path.join(paths.artifacts, filename)
        with open(output_path, "wb") as handle:
            handle.write(self._capture_screencap_bytes(target_id))
        rel_path = _safe_rel(output_path, self._workspace_root(target_id))
        TARGET_MANAGER.update_mobile_ai_runtime(
            target_id,
            {
                "current_action": "capture screenshot",
                "current_tool": "adb",
                "last_artifact": rel_path,
                "last_heartbeat": _now(),
            },
        )
        if emit_event:
            self._emit_event(
                target_id,
                title="Screenshot captured",
                summary=rel_path,
                tooltip="Captured mobile screen for operator review.",
                tool="adb",
                current_action="screenshot",
                artifact_path=rel_path,
            )
        return {"ok": True, "artifact_path": rel_path}

    def app_action(self, target_id: str, action: str, value: str = "", extra: str = "") -> Dict[str, Any]:
        clean_action = str(action or "").strip().lower()
        if clean_action == "install_apk":
            apk_path = value.strip()
            if not apk_path:
                candidate = os.path.join(Config.BASE_DIR, "workspace", "uploads", f"{target_id}.apk")
                apk_path = candidate if os.path.exists(candidate) else ""
            if not apk_path or not os.path.isfile(apk_path):
                raise FileNotFoundError("APK file not found for install action.")
            runtime = self._require_running(target_id)
            if self._runtime_transport(runtime) == "docker_exec_adb":
                container = str(runtime.get("emulator_container") or "").strip()
                container_path = f"/root/emmu-lab/{os.path.basename(apk_path)}"
                copy_result = self._run(["docker", "cp", apk_path, f"{container}:{container_path}"], timeout=180)
                if copy_result.returncode != 0:
                    raise RuntimeError((copy_result.stderr or copy_result.stdout or "docker cp failed").strip())
                result = self._run_adb_args(runtime, ["install", "-r", container_path], timeout=300)
            else:
                result = self._run_adb_args(runtime, ["install", "-r", apk_path], timeout=300)
            output = (result.stdout or "") + (("\n" + result.stderr) if result.stderr else "")
            return {"ok": result.returncode == 0, "returncode": result.returncode, "output": output.strip()}
        if clean_action == "uninstall":
            package_name = value.strip() or (TARGET_MANAGER.get_target(target_id) or {}).get("package_name") or ""
            return self.run_adb(target_id, f"uninstall {shlex.quote(package_name)}")
        if clean_action == "launch":
            package_name = value.strip()
            extra_args = shlex.split(extra or "")
            return self.run_adb(
                target_id,
                " ".join(["shell", "monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1", *extra_args]),
            )
        if clean_action == "start_activity":
            component = value.strip()
            flags = extra.strip()
            command = f"shell am start -n {shlex.quote(component)}"
            if flags:
                command = f"{command} {flags}"
            return self.run_adb(target_id, command)
        if clean_action == "force_stop":
            package_name = value.strip() or (TARGET_MANAGER.get_target(target_id) or {}).get("package_name") or ""
            return self.run_adb(target_id, f"shell am force-stop {shlex.quote(package_name)}")
        if clean_action == "clear_data":
            package_name = value.strip() or (TARGET_MANAGER.get_target(target_id) or {}).get("package_name") or ""
            return self.run_adb(target_id, f"shell pm clear {shlex.quote(package_name)}")
        if clean_action == "tap":
            return self.run_adb(target_id, f"shell input tap {value.strip()}")
        if clean_action == "text":
            safe_text = value.replace(" ", "%s")
            return self.run_adb(target_id, f"shell input text {shlex.quote(safe_text)}")
        if clean_action == "keyevent":
            return self.run_adb(target_id, f"shell input keyevent {value.strip()}")
        if clean_action == "swipe":
            coords = f"{value.strip()} {extra.strip()}".strip()
            return self.run_adb(target_id, f"shell input swipe {coords}")
        if clean_action == "screenshot":
            return self._write_screenshot_artifact(target_id, emit_event=True)
        if clean_action == "shell":
            return self.run_adb(target_id, f"shell {value}")
        raise ValueError(f"Unsupported app action: {action}")

    def frida_action(self, target_id: str, action: str, script_path: str = "", package_name: str = "") -> Dict[str, Any]:
        clean_action = str(action or "").strip().lower()
        runtime = self._require_running(target_id)
        if clean_action == "ps":
            result = self._run(["frida-ps", "-U"], timeout=180)
        elif clean_action == "start-server":
            stop_result = self._run_adb_args(runtime, ["shell", "pkill", "-f", "frida-server"], timeout=60)
            _ = stop_result
            result = self._run_adb_args(
                runtime,
                [
                    "shell",
                    "sh",
                    "-c",
                    "nohup /data/local/tmp/frida-server >/data/local/tmp/frida.log 2>&1 &",
                ],
                timeout=60,
            )
        elif clean_action == "attach-script":
            if not script_path:
                raise ValueError("script_path is required for attach-script.")
            host_script = os.path.join(self._workspace_root(target_id), script_path.replace("/", os.sep))
            if not os.path.isfile(host_script):
                raise FileNotFoundError(f"Frida script not found: {script_path}")
            target_pkg = package_name or (TARGET_MANAGER.get_target(target_id) or {}).get("package_name") or ""
            result = self._run(
                ["frida", "-U", "-f", target_pkg, "-l", host_script, "--no-pause"],
                timeout=240,
            )
        else:
            raise ValueError(f"Unsupported frida action: {action}")

        output = (result.stdout or "") + (("\n" + result.stderr) if result.stderr else "")
        summary = (output.strip().splitlines() or [f"frida {clean_action} executed"])[0][:220]
        TARGET_MANAGER.update_mobile_ai_runtime(
            target_id,
            {
                "current_action": f"frida:{clean_action}",
                "current_tool": "frida",
                "last_heartbeat": _now(),
                "error": "" if result.returncode == 0 else summary,
            },
        )
        self._emit_event(
            target_id,
            title="Frida action",
            summary=summary,
            tooltip=output[:1200] or clean_action,
            severity="info" if result.returncode == 0 else "error",
            tool="frida",
            current_action=clean_action,
        )
        return {
            "ok": result.returncode == 0,
            "returncode": result.returncode,
            "output": output.strip(),
        }

    def collect_artifact(self, target_id: str, artifact_type: str) -> Dict[str, Any]:
        clean_type = str(artifact_type or "").strip().lower()
        paths = self._paths(target_id)
        if clean_type == "logcat":
            filename = f"logcat_{int(_now())}.txt"
            output_path = os.path.join(paths.artifacts, filename)
            result = self.run_adb(target_id, "logcat -d")
            with open(output_path, "w", encoding="utf-8", errors="ignore") as handle:
                handle.write(result.get("output") or "")
            rel_path = _safe_rel(output_path, self._workspace_root(target_id))
        elif clean_type == "uiautomator":
            dump_name = f"ui_dump_{int(_now())}.xml"
            remote = f"/data/local/tmp/{dump_name}"
            self.run_adb(target_id, f"shell uiautomator dump {shlex.quote(remote)}")
            result = self.run_adb(target_id, f"shell cat {shlex.quote(remote)}")
            output_path = os.path.join(paths.artifacts, dump_name)
            with open(output_path, "w", encoding="utf-8", errors="ignore") as handle:
                handle.write(result.get("output") or "")
            rel_path = _safe_rel(output_path, self._workspace_root(target_id))
        elif clean_type == "screenshot":
            return self._write_screenshot_artifact(target_id, emit_event=True)
        elif clean_type == "package_info":
            package_name = (TARGET_MANAGER.get_target(target_id) or {}).get("package_name") or ""
            result = self.run_adb(target_id, f"shell dumpsys package {shlex.quote(package_name)}")
            output_path = os.path.join(paths.artifacts, f"package_info_{int(_now())}.txt")
            with open(output_path, "w", encoding="utf-8", errors="ignore") as handle:
                handle.write(result.get("output") or "")
            rel_path = _safe_rel(output_path, self._workspace_root(target_id))
        else:
            raise ValueError(f"Unsupported artifact type: {artifact_type}")

        TARGET_MANAGER.update_mobile_ai_runtime(
            target_id,
            {
                "last_artifact": rel_path,
                "last_heartbeat": _now(),
            },
        )
        self._emit_event(
            target_id,
            title="Artifact collected",
            summary=rel_path,
            tooltip=f"Collected mobile artifact: {clean_type}",
            tool="artifact",
            current_action=clean_type,
            artifact_path=rel_path,
        )
        return {"ok": True, "artifact_path": rel_path}


MOBILE_LAB_MANAGER = MobileLabRuntimeManager()
