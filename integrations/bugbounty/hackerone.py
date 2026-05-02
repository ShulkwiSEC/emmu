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

    def _post(self, endpoint: str, json_data: dict = None) -> dict:
        """Send a POST request to the HackerOne API."""
        url = f"{self.BASE_URL}{endpoint}"
        response = requests.post(
            url,
            auth=self.auth,
            headers={**self.headers, "Content-Type": "application/json"},
            json=json_data,
            timeout=30,
        )
        response.raise_for_status()
        return response.json()

    def get_hacktivity(self, query_string: str = "", page: int = 1, page_size: int = 100) -> dict:
        """Fetch HackerOne Hacktivity items via the official Hacker API."""
        params = {
            "page[number]": max(1, int(page or 1)),
            "page[size]": max(1, min(int(page_size or 100), 100)),
        }
        if query_string:
            params["queryString"] = query_string
        return self._get("/hackers/hacktivity", params)

    def create_report(
        self,
        team_handle: str,
        title: str,
        vulnerability_information: str,
        impact: str = "",
        severity_rating: str = "medium",
        weakness_id: int = None,
        structured_scope_id: int = None,
    ) -> dict:
        """Submit a new vulnerability report to a HackerOne program.

        Uses POST /hackers/reports with JSONAPI payload.
        severity_rating: none | low | medium | high | critical
        """
        attributes = {
            "team_handle": str(team_handle or "").strip(),
            "title": str(title or "").strip(),
            "vulnerability_information": str(vulnerability_information or "").strip(),
            "impact": str(impact or "").strip(),
            "severity_rating": str(severity_rating or "medium").strip().lower(),
        }
        if weakness_id is not None:
            attributes["weakness_id"] = int(weakness_id)
        if structured_scope_id is not None:
            attributes["structured_scope_id"] = int(structured_scope_id)

        payload = {"data": {"type": "report", "attributes": attributes}}
        logger.info("Submitting report to HackerOne program '%s': %s", team_handle, title)
        return self._post("/hackers/reports", payload)

    def get_my_reports(self, page: int = 1, page_size: int = 25) -> dict:
        """Fetch the authenticated hacker's own reports."""
        return self._get("/hackers/me/reports", {
            "page[number]": max(1, int(page or 1)),
            "page[size]": max(1, min(int(page_size or 100), 100)),
        })

    def get_report(self, report_id: str) -> dict:
        """Fetch a specific report by its HackerOne ID."""
        return self._get(f"/hackers/reports/{report_id}")
