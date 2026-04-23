# integrations/bugbounty/hackerone.py

import requests
import logging
from core.core.config import Config

logger = logging.getLogger(__name__)


class HackerOneClient:
    BASE_URL = "https://api.hackerone.com/v1"
    
    def __init__(self):
        self.api_key = getattr(Config, 'HACKERONE_API_KEY', None)
        self.username = getattr(Config, 'HACKERONE_USERNAME', None)
        
        if not self.api_key or not self.username:
            raise ValueError("HACKERONE_API_KEY and HACKERONE_USERNAME required in Config")
        
        self.auth = (self.username, self.api_key)
        self.headers = {
            "Accept": "application/json",
            "User-Agent": "emmu-bugbounty-agent/1.0"
        }
    
    def _get(self, endpoint: str, params: dict = None) -> dict:
        url = f"{self.BASE_URL}{endpoint}"
        response = requests.get(
            url,
            auth=self.auth,
            headers=self.headers,
            params=params,
            timeout=30
        )
        response.raise_for_status()
        return response.json()
    
    def get_all_programs(self) -> list:
        """Fetch all programs with basic details"""
        all_programs = []
        page = 1
        
        while True:
            data = self._get("/hackers/programs", {
                "page[number]": page,
                "page[size]": 100
            })
            
            programs = data.get("data", [])
            if not programs:
                break
            
            all_programs.extend(programs)
            
            links = data.get("links", {})
            if "next" not in links or not links["next"]:
                break
            page += 1
        
        return all_programs
    
    def get_program_details(self, handle: str) -> dict:
        """Fetch full program details including scopes"""
        # Get program info
        program = self._get(f"/hackers/programs/{handle}")
        
        # Get structured scopes
        scopes = []
        page = 1
        while True:
            scope_data = self._get(
                f"/hackers/programs/{handle}/structured_scopes",
                {"page[number]": page, "page[size]": 100}
            )
            scope_list = scope_data.get("data", [])
            if not scope_list:
                break
            scopes.extend(scope_list)
            
            links = scope_data.get("links", {})
            if "next" not in links or not links["next"]:
                break
            page += 1
        
        # Get weaknesses
        try:
            weaknesses_data = self._get(f"/hackers/programs/{handle}/weaknesses")
            weaknesses = weaknesses_data.get("data", [])
        except:
            weaknesses = []
        
        return {
            "program": program,
            "structured_scopes": scopes,
            "weaknesses": weaknesses
        }

    def get_hacktivity(self, query_string: str = "", page: int = 1, page_size: int = 100) -> dict:
        """Fetch HackerOne Hacktivity items via the official Hacker API."""
        params = {
            "page[number]": max(1, int(page or 1)),
            "page[size]": max(1, min(int(page_size or 100), 100)),
        }
        if query_string:
            params["queryString"] = query_string
        return self._get("/hackers/hacktivity", params)
