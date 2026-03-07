import datetime
import json
import os
import uuid
from typing import Dict, List, Optional


class WriteupManager:
    def __init__(self):
        self.data_dir = os.path.join(os.getcwd(), "data")
        self.file_path = os.path.join(self.data_dir, "writeups.json")
        self._init_storage()

    def _init_storage(self):
        os.makedirs(self.data_dir, exist_ok=True)
        if not os.path.exists(self.file_path):
            initial_data = [
                {
                    "id": str(uuid.uuid4()),
                    "title": "Welcome to emmu Intelligence",
                    "subtitle": "Defining the next generation of autonomous Red Teaming.",
                    "content": "emmu is not just an agent; it's a multi-specialist orchestration layer. This writeup explores our transition from simple command-line tools to a full-spectrum Cybersecurity AI (CAI) bridge.\n\nWe focus on surgical precision and verifiable findings.",
                    "image_url": "/static/images/banner_wellcome.png",
                    "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
                    "author": "emmu-core",
                }
            ]
            self.save_writeups(initial_data)

    def get_writeups(self) -> List[Dict]:
        try:
            with open(self.file_path, "r") as f:
                return json.load(f)
        except:
            return []

    def get_writeup(self, writeup_id: str) -> Optional[Dict]:
        writeups = self.get_writeups()
        for w in writeups:
            if w["id"] == writeup_id:
                return w
        return None

    def save_writeups(self, data: List[Dict]):
        with open(self.file_path, "w") as f:
            json.dump(data, f, indent=4)

    def add_writeup(self, title: str, subtitle: str, content: str, image_url: str):
        writeups = self.get_writeups()
        new_writeup = {
            "id": str(uuid.uuid4()),
            "title": title,
            "subtitle": subtitle,
            "content": content,
            "image_url": image_url,
            "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "author": "emmu-specialist",
        }
        writeups.insert(0, new_writeup)
        self.save_writeups(writeups)


# Singleton
WRITEUP_MANAGER = WriteupManager()
