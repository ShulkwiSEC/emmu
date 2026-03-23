import aiohttp
import logging
from typing import List, Dict, Any, Optional
from core.ctf.api_clients.base import BaseCTFClient

logger = logging.getLogger("emmu-ctf-ctfd")

class CTFdClient(BaseCTFClient):
    """
    Client for the CTFd v1 API.
    """
    
    def __init__(self, endpoint: str, token: Optional[str] = None, config: Optional[Dict[str, Any]] = None):
        super().__init__(endpoint, token, config)
        self.headers = {
            "Content-Type": "application/json",
            "User-Agent": "emmu-ctf-manager/1.0",
            "Accept-Encoding": "identity"
        }
        if self.token:
            # Smart Auth: If it looks like a cookie string (contains =), use Cookie header
            # Otherwise, use standard Bearer Authorization
            if "=" in self.token:
                self.headers["Cookie"] = self.token
            else:
                self.headers["Authorization"] = f"Bearer {self.token}"

    async def get_challenges(self) -> List[Dict[str, Any]]:
        url = f"{self.endpoint}/api/v1/challenges"
        async with aiohttp.ClientSession(headers=self.headers) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    logger.error(f"Failed to fetch challenges: {resp.status} - {text}")
                    return []
                
                data = await resp.json()
                challenges = data.get("data", [])
                
                normalized = []
                for chall in challenges:
                    normalized.append({
                        "external_id": str(chall.get("id")),
                        "name": chall.get("name"),
                        "category": chall.get("category"),
                        "points": chall.get("value", 0),
                        "status": "Solved" if chall.get("solved_by_me") else "Unsolved"
                    })
                return normalized

    async def get_challenge_details(self, challenge_id: str) -> Dict[str, Any]:
        url = f"{self.endpoint}/api/v1/challenges/{challenge_id}"
        async with aiohttp.ClientSession(headers=self.headers) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return {}
                
                data = await resp.json()
                chall = data.get("data", {})
                
                # Extract files
                files = []
                for f_path in chall.get("files", []):
                    # CTFd files are often just paths like /files/abc.../file.zip
                    # or they might be objects in some versions
                    if isinstance(f_path, str):
                        filename = f_path.split("/")[-1].split("?")[0]
                        url = f_path if f_path.startswith("http") else f"{self.endpoint}{f_path}"
                        files.append({"name": filename, "url": url})
                    elif isinstance(f_path, dict):
                        # Some plugins/versions return dicts
                        files.append({
                            "name": f_path.get("location", "").split("/")[-1],
                            "url": f"{self.endpoint}{f_path.get('location')}"
                        })
                
                return {
                    "external_id": str(chall.get("id")),
                    "name": chall.get("name"),
                    "description": chall.get("description"),
                    "category": chall.get("category"),
                    "points": chall.get("value", 0),
                    "files": files
                }

    async def submit_flag(self, challenge_id: str, flag: str) -> bool:
        url = f"{self.endpoint}/api/v1/challenges/attempt"
        payload = {
            "challenge_id": int(challenge_id),
            "submission": flag
        }
        async with aiohttp.ClientSession(headers=self.headers) as session:
            async with session.post(url, json=payload) as resp:
                if resp.status != 200:
                    return False
                
                data = await resp.json()
                # CTFd returns a "status" like "correct" or "already_solved"
                status = data.get("data", {}).get("status")
                return status in ["correct", "already_solved"]

    async def get_leaderboard(self) -> List[Dict[str, Any]]:
        url = f"{self.endpoint}/api/v1/scoreboard"
        async with aiohttp.ClientSession(headers=self.headers) as session:
            async with session.get(url) as resp:
                if resp.status != 200: return []
                data = await resp.json()
                # Scoreboard data is in "data"
                board = data.get("data", [])
                return [{
                    "pos": i+1,
                    "name": t.get("name"),
                    "score": t.get("score")
                } for i, t in enumerate(board[:50])] # Top 50

    async def get_notifications(self) -> List[Dict[str, Any]]:
        url = f"{self.endpoint}/api/v1/notifications"
        async with aiohttp.ClientSession(headers=self.headers) as session:
            async with session.get(url) as resp:
                if resp.status != 200: return []
                data = await resp.json()
                notifs = data.get("data", [])
                return [{
                    "id": n.get("id"),
                    "title": n.get("title"),
                    "content": n.get("content"),
                    "date": n.get("date")
                } for n in notifs]
