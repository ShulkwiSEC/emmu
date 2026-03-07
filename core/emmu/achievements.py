import json
import os
from typing import Dict, List


class AchievementManager:
    def __init__(self):
        self.data_dir = os.path.join(os.getcwd(), "data")
        self.file_path = os.path.join(self.data_dir, "achievements.json")
        self._init_storage()

    def _init_storage(self):
        os.makedirs(self.data_dir, exist_ok=True)
        if not os.path.exists(self.file_path):
            initial_data = [
                {
                    "category": "Solved",
                    "title": "The Sage RCE Oracle",
                    "description": "Bypassed complex file header checks to achieve full RCE on legacy payroll systems.",
                },
                {
                    "category": "Found",
                    "title": "Unauthenticated JWT Leak",
                    "description": "Identified an esoteric JWK endpoint exposure leading to full administrative takeover.",
                },
                {
                    "category": "Did",
                    "title": "System Self-Optimization",
                    "description": "Refactored its own notification bridge to support proactive out-of-band alerts.",
                },
            ]
            self.save_achievements(initial_data)

    def get_achievements(self) -> List[Dict[str, str]]:
        try:
            with open(self.file_path, "r") as f:
                return json.load(f)
        except:
            return []

    def save_achievements(self, data: List[Dict[str, str]]):
        with open(self.file_path, "w") as f:
            json.dump(data, f, indent=4)

    def add_achievement(self, category: str, title: str, description: str):
        achievements = self.get_achievements()
        achievements.insert(
            0, {"category": category, "title": title, "description": description}
        )
        # Keep only last 20 for propaganda performance
        self.save_achievements(achievements[:20])


# Singleton
ACHIEVEMENT_MANAGER = AchievementManager()
