# integrations/bugbounty/Intigriti.py

import requests
import logging
from core.core.config import Config

logger = logging.getLogger(__name__)


class IntigritiClient:
    BASE_URL = "https://api.intigriti.com/external/researcher"
    
    def __init__(self):
        self.token = getattr(Config, 'INTIGRITI_API_TOKEN', None)
        
        if not self.token:
            raise ValueError("INTIGRITI_API_TOKEN required in Config")
        
        self.headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "User-Agent": "emmu-bugbounty-agent/1.0"
        }
    
    def _get(self, endpoint: str, params: dict = None) -> dict:
        url = f"{self.BASE_URL}/{endpoint.lstrip('/')}"
        response = requests.get(
            url,
            headers=self.headers,
            params=params,
            timeout=30
        )
        response.raise_for_status()
        return response.json()
    
    def get_all_programs(self) -> list:
        """Fetch all programs with pagination"""
        all_programs = []
        offset = 0
        limit = 500  # Max allowed
        
        while True:
            data = self._get("v1/programs", {
                "limit": limit,
                "offset": offset
            })
            
            programs = data.get("data", [])
            if not programs:
                break
            
            all_programs.extend(programs)
            
            # Check if we've got all programs
            max_count = data.get("maxCount", 0)
            if len(all_programs) >= max_count:
                break
            
            offset += limit
        
        return all_programs
    
    def get_program_details(self, program_id: str) -> dict:
        """Fetch full program details by program ID (GUID)"""
        return self._get(f"v1/programs/{program_id}")
    
    def get_program_domains(self, program_id: str, version_id: str) -> dict:
        """Fetch program domains/scope - requires version_id from program details"""
        return self._get(f"v1/programs/{program_id}/domains/{version_id}")
    
    def get_program_rules(self, program_id: str, version_id: str) -> dict:
        """Fetch rules of engagement - requires version_id"""
        return self._get(f"v1/programs/{program_id}/rules-of-engagements/{version_id}")
    
    def get_program_activities(self, created_since: int = None) -> dict:
        """Fetch program activities"""
        params = {"limit": 500, "offset": 0}
        if created_since:
            params["createdSince"] = created_since
        return self._get("v1/programs/activities", params)

    def get_submissions(self, program_id: str = None, limit: int = 50, offset: int = 0) -> dict:
        """Fetch submissions (company-side endpoint, requires company token).

        Note: The Intigriti researcher API does NOT expose a submission creation
        endpoint. Report submission for Intigriti targets is handled via local
        staging with copy/download export. This method is provided for
        read-only tracking if the user has a company-level API token.
        """
        params = {"limit": min(int(limit or 50), 500), "offset": max(0, int(offset or 0))}
        endpoint = "v2/submissions"
        if program_id:
            endpoint = f"v2/programs/{program_id}/submissions"
        try:
            return self._get(endpoint, params)
        except Exception as exc:
            logger.warning("Intigriti submissions endpoint unavailable (researcher tokens lack access): %s", exc)
            return {"records": [], "maxCount": 0, "note": "Submissions endpoint requires company-level API access."}