import aiohttp
import logging
import re
from typing import Any, Dict, List, Optional

from core.ctf.api_clients.base import BaseCTFClient, FlagSubmissionResult

logger = logging.getLogger("emmu-ctf-ctfd")


class CTFdClient(BaseCTFClient):
    """
    Client for the CTFd v1 API.

    Supports API token auth and browser-session cookie auth.
    Cookie-backed submissions require a CSRF token, so this client fetches and
    refreshes `csrfNonce` from the challenges page when needed.
    """

    def __init__(self, endpoint: str, token: Optional[str] = None, config: Optional[Dict[str, Any]] = None):
        super().__init__(endpoint, token, config)
        self._csrf_token = ""
        self._cookie_auth = bool(self.token and "=" in self.token)
        self._auth_mode = (self.config.get("auth_mode") or "auto").lower()
        self._common_headers = {
            "Content-Type": "application/json",
            "User-Agent": "emmu-ctf-manager/1.0",
            "Accept-Encoding": "identity",
        }

    def _build_headers(self, include_csrf: bool = False) -> Dict[str, str]:
        headers = dict(self._common_headers)
        token = (self.token or "").strip()
        if not token:
            return headers

        auth_mode = self._auth_mode
        if auth_mode == "auto":
            if self._cookie_auth:
                auth_mode = "cookie"
            elif token.lower().startswith("bearer "):
                auth_mode = "bearer"
                token = token.split(None, 1)[1].strip()
            elif token.lower().startswith("token "):
                auth_mode = "token"
                token = token.split(None, 1)[1].strip()
            else:
                auth_mode = "token"

        if auth_mode == "cookie":
            headers["Cookie"] = token
        elif auth_mode == "bearer":
            headers["Authorization"] = f"Bearer {token}"
        else:
            headers["Authorization"] = f"Token {token}"

        if include_csrf and self._csrf_token:
            headers["CSRF-Token"] = self._csrf_token

        return headers

    async def _fetch_csrf_token(self, session: aiohttp.ClientSession) -> str:
        url = f"{self.endpoint}/challenges"
        async with session.get(url, headers=self._build_headers()) as resp:
            page = await resp.text()
        patterns = [
            r"csrfNonce':\s*\"([^\"]+)\"",
            r'csrfNonce":\s*"([^"]+)"',
            r'name="nonce"[^>]*value="([^"]+)"',
            r'id="nonce"[^>]*value="([^"]+)"',
        ]
        for pattern in patterns:
            match = re.search(pattern, page)
            if match:
                self._csrf_token = match.group(1)
                return self._csrf_token
        raise RuntimeError("Could not find CTFd CSRF token on /challenges page")

    @staticmethod
    def _normalize_submit_result(data: Dict[str, Any]) -> FlagSubmissionResult:
        payload = data.get("data", {}) if isinstance(data, dict) else {}
        status = (payload.get("status") or payload.get("result") or "").strip().lower()
        message = str(payload.get("message") or payload.get("msg") or "").strip()

        if status in {"correct", "already_solved", "incorrect"}:
            display = f"{status.upper()} — {message}".strip(" —")
            return FlagSubmissionResult(status=status, message=message, display=display)

        lowered_message = message.lower()
        if "already solved" in lowered_message:
            return FlagSubmissionResult("already_solved", message, f"ALREADY SOLVED — {message}".strip())
        if any(marker in lowered_message for marker in ("correct", "accepted")):
            return FlagSubmissionResult("correct", message, f"CORRECT — {message}".strip())
        if any(marker in lowered_message for marker in ("incorrect", "wrong", "rejected")):
            return FlagSubmissionResult("incorrect", message, f"INCORRECT — {message}".strip())

        display = message or f"Unknown CTFd submission response: {data}"
        return FlagSubmissionResult("error", message or "unknown", display)

    async def get_challenges(self) -> List[Dict[str, Any]]:
        url = f"{self.endpoint}/api/v1/challenges"
        async with aiohttp.ClientSession(headers=self._build_headers()) as session:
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
                        "status": "Solved" if chall.get("solved_by_me") else "Unsolved",
                    })
                return normalized

    async def get_challenge_details(self, challenge_id: str) -> Dict[str, Any]:
        url = f"{self.endpoint}/api/v1/challenges/{challenge_id}"
        async with aiohttp.ClientSession(headers=self._build_headers()) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    logger.error(f"Failed to fetch challenge details {challenge_id}: {resp.status} - {text}")
                    return {}

                data = await resp.json()
                chall = data.get("data", {})

                files = []
                for f_path in chall.get("files", []):
                    if isinstance(f_path, str):
                        filename = f_path.split("/")[-1].split("?")[0]
                        url = f_path if f_path.startswith("http") else f"{self.endpoint}{f_path}"
                        files.append({"name": filename, "url": url})
                    elif isinstance(f_path, dict):
                        location = f_path.get("location", "")
                        files.append({
                            "name": location.split("/")[-1],
                            "url": location if location.startswith("http") else f"{self.endpoint}{location}",
                        })

                return {
                    "external_id": str(chall.get("id")),
                    "name": chall.get("name"),
                    "description": chall.get("description"),
                    "category": chall.get("category"),
                    "points": chall.get("value", 0),
                    "files": files,
                    "metadata": {
                        "connection_info": chall.get("connection_info") or "",
                        "tags": chall.get("tags") or [],
                        "hints": chall.get("hints") or [],
                        "solves": chall.get("solves"),
                    },
                }

    async def submit_flag(self, challenge_id: str, flag: str) -> FlagSubmissionResult:
        url = f"{self.endpoint}/api/v1/challenges/attempt"
        payload = {
            "challenge_id": int(challenge_id),
            "submission": flag,
        }

        async with aiohttp.ClientSession() as session:
            headers = self._build_headers()
            if self._cookie_auth:
                try:
                    await self._fetch_csrf_token(session)
                    headers = self._build_headers(include_csrf=True)
                except Exception as exc:
                    logger.error(f"Failed to fetch CSRF token for CTFd submission: {exc}")
                    return FlagSubmissionResult("error", str(exc), f"submit_flag error: {exc}")

            async with session.post(url, json=payload, headers=headers) as resp:
                if resp.status == 403 and self._cookie_auth:
                    try:
                        await self._fetch_csrf_token(session)
                    except Exception as exc:
                        logger.error(f"Failed to refresh CSRF token after 403: {exc}")
                        return FlagSubmissionResult("error", str(exc), f"submit_flag error: {exc}")
                    retry_headers = self._build_headers(include_csrf=True)
                    async with session.post(url, json=payload, headers=retry_headers) as retry_resp:
                        if retry_resp.status != 200:
                            text = await retry_resp.text()
                            msg = f"CTFd submit failed ({retry_resp.status}): {text}"
                            logger.error(msg)
                            return FlagSubmissionResult("error", msg, msg)
                        data = await retry_resp.json()
                        return self._normalize_submit_result(data)

                if resp.status != 200:
                    text = await resp.text()
                    msg = f"CTFd submit failed ({resp.status}): {text}"
                    logger.error(msg)
                    return FlagSubmissionResult("error", msg, msg)

                data = await resp.json()
                return self._normalize_submit_result(data)

    async def get_leaderboard(self) -> List[Dict[str, Any]]:
        url = f"{self.endpoint}/api/v1/scoreboard"
        async with aiohttp.ClientSession(headers=self._build_headers()) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json()
                board = data.get("data", [])
                return [{
                    "pos": i + 1,
                    "name": t.get("name"),
                    "score": t.get("score"),
                } for i, t in enumerate(board[:50])]

    async def get_notifications(self) -> List[Dict[str, Any]]:
        url = f"{self.endpoint}/api/v1/notifications"
        async with aiohttp.ClientSession(headers=self._build_headers()) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json()
                notifs = data.get("data", [])
                return [{
                    "id": n.get("id"),
                    "title": n.get("title"),
                    "content": n.get("content"),
                    "date": n.get("date"),
                } for n in notifs]
