import logging
from typing import Any, Dict, List

logger = logging.getLogger("emmu-analysis-plugins")


class AnalysisPluginRegistry:
    def __init__(self):
        self.ui_tabs: Dict[str, Dict[str, Any]] = {}

    def register_ui_tab(
        self,
        tab_id: str = "",
        name: str = "",
        icon: str = "[]",
        color: str = "primary",
        render_js: str = "return JSON.stringify(it);",
        *,
        id: str = "",
    ):
        real_id = tab_id or id
        if not real_id:
            logger.warning("Analysis plugin tab registration missing id")
            return
        self.ui_tabs[real_id] = {
            "id": real_id,
            "name": name or real_id,
            "icon": icon,
            "color": color,
            "render_js": render_js,
        }

    def get_ui_plugins(self) -> List[Dict[str, Any]]:
        return list(self.ui_tabs.values())


ANALYSIS_PLUGIN_REGISTRY = AnalysisPluginRegistry()

