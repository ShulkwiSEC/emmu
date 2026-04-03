import aiohttp
import logging
from typing import List, Dict, Any, Optional
from core.ctf.api_clients.base import BaseCTFClient, FlagSubmissionResult

logger = logging.getLogger("emmu-ctf-rctf")

class RCTFClient(BaseCTFClient):
    """
    Client for the rCTF v1 API.
    """
    
    def __init__(self, endpoint: str, token: Optional[str] = None, config: Optional[Dict[str, Any]] = None):
        super().__init__(endpoint, token, config)
        self.headers = {
            "Content-Type": "application/json",
            "User-Agent": "emmu-ctf-manager/1.0",
            "Accept-Encoding": "identity"
        }
        if self.token:
            if "=" in self.token:
                self.headers["Cookie"] = self.token
            else:
                self.headers["Authorization"] = f"Bearer {self.token}"

    async def get_challenges(self) -> List[Dict[str, Any]]:
        url = f"{self.endpoint}/api/v1/challs"
        async with aiohttp.ClientSession(headers=self.headers) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return []
                
                data = await resp.json()
                # rCTF response is often { "kind": "goodChalls", "message": "...", "data": [...] }
                challenges = data.get("data", [])
                
                normalized = []
                for chall in challenges:
                    normalized.append({
                        "external_id": chall.get("id"),
                        "name": chall.get("name"),
                        "category": chall.get("category"),
                        "points": chall.get("points", 0),
                        "status": "Unsolved" # rCTF list doesn't always show solve status per user here
                    })
                return normalized

    async def get_challenge_details(self, challenge_id: str) -> Dict[str, Any]:
        # rCTF often returns full details in the initial list, but let's see
        # We might need to fetch files separately or find them in the data
        url = f"{self.endpoint}/api/v1/challs"
        async with aiohttp.ClientSession(headers=self.headers) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return {}
                
                data = await resp.json()
                challenges = data.get("data", [])
                chall = next((c for c in challenges if c.get("id") == challenge_id), None)
                
                if not chall:
                    return {}
                
                # Extract files
                files = []
                for f in chall.get("files", []):
                    # rCTF files are usually { "name": "...", "url": "..." }
                    files.append({
                        "name": f.get("name"),
                        "url": f.get("url")
                    })
                
                return {
                    "external_id": chall.get("id"),
                    "name": chall.get("name"),
                    "description": chall.get("description"),
                    "category": chall.get("category"),
                    "points": chall.get("points", 0),
                    "files": files,
                    "metadata": {
                        "connection_info": chall.get("connection_info") or "",
                        "tags": chall.get("tags") or [],
                        "hints": chall.get("hints") or [],
                        "solves": chall.get("solves"),
                    },
                }

    async def submit_flag(self, challenge_id: str, flag: str) -> FlagSubmissionResult:
        url = f"{self.endpoint}/api/v1/challs/{challenge_id}/submit"
        payload = {
            "flag": flag
        }
        async with aiohttp.ClientSession(headers=self.headers) as session:
            async with session.post(url, json=payload) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    msg = f"rCTF submit failed ({resp.status}): {text}"
                    logger.error(msg)
                    return FlagSubmissionResult("error", msg, msg)
                
                data = await resp.json()
                kind = (data.get("kind") or "").strip()
                message = str(data.get("message") or "").strip()
                if kind == "goodFlag":
                    return FlagSubmissionResult("correct", message, f"CORRECT — {message}".strip())
                if kind == "alreadySolved":
                    return FlagSubmissionResult("already_solved", message, f"ALREADY SOLVED — {message}".strip())
                if kind in {"badFlag", "wrongFlag"}:
                    return FlagSubmissionResult("incorrect", message, f"INCORRECT — {message}".strip())
                lowered = message.lower()
                if "already solved" in lowered:
                    return FlagSubmissionResult("already_solved", message, f"ALREADY SOLVED — {message}".strip())
                if any(marker in lowered for marker in ("correct", "accepted")):
                    return FlagSubmissionResult("correct", message, f"CORRECT — {message}".strip())
                if any(marker in lowered for marker in ("incorrect", "wrong", "rejected")):
                    return FlagSubmissionResult("incorrect", message, f"INCORRECT — {message}".strip())
                return FlagSubmissionResult("error", message or kind or "unknown", message or kind or "Unknown rCTF submission response")

    async def get_leaderboard(self) -> List[Dict[str, Any]]:
        url = f"{self.endpoint}/api/v1/leaderboard"
        # rCTF leaderboard sometimes needs limit/offset
        async with aiohttp.ClientSession(headers=self.headers) as session:
            async with session.get(url, params={"limit": 50}) as resp:
                if resp.status != 200: return []
                data = await resp.json()
                board = data.get("data", {}).get("leaderboard", [])
                return [{
                    "pos": i+1,
                    "name": t.get("name"),
                    "score": t.get("score")
                } for i, t in enumerate(board)]

    async def get_notifications(self) -> List[Dict[str, Any]]:
        # rCTF notifications vary, some use "integrations" or separate endpoints
        # Using placeholder for now as standard rCTF doesn't have a single "notifications" v1 API
        return []
