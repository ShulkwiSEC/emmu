import abc
from typing import List, Dict, Any, Optional

class BaseCTFClient(abc.ABC):
    """
    Abstract base class for CTF platform API clients.
    """
    
    def __init__(self, endpoint: str, token: Optional[str] = None, config: Optional[Dict[str, Any]] = None):
        self.endpoint = endpoint.rstrip("/")
        self.token = token
        self.config = config or {}

    @abc.abstractmethod
    async def get_challenges(self) -> List[Dict[str, Any]]:
        """
        Fetch all challenges from the platform.
        Returns a list of normalized challenge dicts.
        """
        pass

    @abc.abstractmethod
    async def get_challenge_details(self, challenge_id: str) -> Dict[str, Any]:
        """
        Fetch full details for a specific challenge, including file URLs.
        """
        pass

    @abc.abstractmethod
    async def submit_flag(self, challenge_id: str, flag: str) -> bool:
        """
        Submit a flag for a challenge. Returns True if correct.
        """
        pass

    @abc.abstractmethod
    async def get_leaderboard(self) -> List[Dict[str, Any]]:
        """
        Fetch the current event leaderboard.
        """
        pass

    @abc.abstractmethod
    async def get_notifications(self) -> List[Dict[str, Any]]:
        """
        Fetch platform notifications/announcements.
        """
        pass
