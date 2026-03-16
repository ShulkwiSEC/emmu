"""
plugin_registry.py — Central registry for dynamic web scanner step UI tabs.

Auto-discovery happens at the END of deep.py loading (which imports this module),
not at import time of plugin_registry itself, to avoid circular imports.

Plugin steps should call PLUGIN_REGISTRY.register_ui_tab(...) at module level.
All plugin modules are auto-imported by deep.py's bottom-of-file loop.
"""

import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)


# ── Registry class ────────────────────────────────────────────────────────────

class PluginRegistry:
    def __init__(self):
        self.ui_tabs: Dict[str, Dict] = {}

    def register_ui_tab(
        self,
        tab_id: str = "",
        name: str = "",
        icon: str = "🔌",
        color: str = "primary",
        render_js: str = "return JSON.stringify(it);",
        *,
        # also accept keyword alias used by older call sites
        id: str = "",
    ):
        real_id = tab_id or id
        if not real_id:
            logger.warning("register_ui_tab called without a tab_id — skipping")
            return
        self.ui_tabs[real_id] = {
            "id": real_id,
            "name": name,
            "icon": icon,
            "color": color,
            "render_js": render_js,
        }
        logger.debug("Plugin tab registered: %s (%s)", real_id, name)

    def get_ui_plugins(self) -> List[Dict[str, Any]]:
        return list(self.ui_tabs.values())


PLUGIN_REGISTRY = PluginRegistry()


# ── Convenience module-level alias ────────────────────────────────────────────

def register_ui_tab(
    tab_id: str = "",
    name: str = "",
    icon: str = "🔌",
    color: str = "primary",
    render_js: str = "return JSON.stringify(it);",
    *,
    id: str = "",
):
    PLUGIN_REGISTRY.register_ui_tab(tab_id=tab_id or id, name=name, icon=icon, color=color, render_js=render_js)
