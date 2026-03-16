import requests
from concurrent.futures import ThreadPoolExecutor, as_completed


class Intigriti:
    BASE_URL = "https://api.intigriti.com/external/researcher/v1"

    # confidentialityLevel.id: 1=Internal, 2=Invite-only, 3=Registered, 4=Public
    PRIVATE_CONFIDENTIALITY_IDS = {1, 2}

    # Confirmed type IDs from raw API response:
    # 1=URL, 2=Android, 3=iOS, 4=?, 5=?, 6=?, 7=Wildcard
    WEB_TYPE_IDS    = {1, 7}       # URL + Wildcard
    MOBILE_TYPE_IDS = {2, 3}       # Android + iOS
    ALL_TYPE_IDS    = {1, 2, 3, 7}

    def __init__(self, api_token: str):
        self._session = requests.Session()
        self._session.headers.update({
            "Authorization": f"Bearer {api_token}",
            "Accept":        "application/json",
        })

    def fetch_programs(
        self,
        limit: int              = 30,
        program_type: str       = "web",
        only_private: bool      = False,
        max_reports: int | None = None,
        only_new: bool          = False,
    ) -> list[dict]:

        resp = self._session.get(f"{self.BASE_URL}/programs", timeout=15)
        resp.raise_for_status()

        # Confirmed: {"maxCount": N, "records": [...]}
        items = resp.json().get("records", [])

        candidates = [
            item for item in items
            if self._matches_filters(item, only_private, max_reports, only_new)
        ][:limit * 2]

        if not candidates:
            return []

        results = []
        with ThreadPoolExecutor(max_workers=8) as pool:
            future_to_item = {
                pool.submit(self._fetch_scope, item, program_type): item
                for item in candidates
            }
            for future in as_completed(future_to_item):
                item = future_to_item[future]
                try:
                    domains = future.result()
                except Exception as e:
                    print(f"[IG] scope error {item.get('handle')}: {e}")
                    continue

                if program_type != "any" and not domains:
                    continue

                handle = item.get("handle") or item.get("id", "")
                detail = item.get("webLinks", {}).get("detail", "")

                results.append({
                    "name":         item.get("name", handle),
                    "handle":       handle,
                    "platform":     "intigriti",
                    "domains":      domains,
                    "url":          self._build_url(detail, handle),
                    "managed":      (item.get("confidentialityLevel") or {}).get("id") in self.PRIVATE_CONFIDENTIALITY_IDS,
                    "report_count": 0,
                    "launched_at":  "",
                })

                if len(results) >= limit:
                    break

        return results[:limit]

    # ── helpers ───────────────────────────────────────────────────────────────

    def _fetch_scope(self, item: dict, program_type: str) -> list[str]:
        """
        Confirmed: GET /external/researcher/v1/programs/{uuid} → 200
        uuid = item["id"] (UUID string, NOT handle)
        """
        try:
            uuid = item.get("id", "")
            if not uuid:
                return []

            resp = self._session.get(
                f"{self.BASE_URL}/programs/{uuid}",
                timeout=10,
            )
            if not resp.ok:
                return []

            return self._extract_domains(resp.json(), program_type)

        except Exception:
            return []

    def _extract_domains(self, data: dict, program_type: str) -> list[str]:
        """
        Confirmed response structure:
          data["domains"] = {
            "id": "...",
            "createdAt": ...,
            "content": [
              {
                "type": {"id": 7, "value": "Wildcard"},
                "endpoint": "*.example.com",
                ...
              }
            ]
          }
        Type IDs: 1=URL, 2=Android, 3=iOS, 7=Wildcard
        """
        if program_type == "web":
            allowed_ids = self.WEB_TYPE_IDS
        elif program_type == "mobile":
            allowed_ids = self.MOBILE_TYPE_IDS
        else:
            allowed_ids = self.ALL_TYPE_IDS

        domains = []

        # domains is an object with a "content" list, NOT a direct list
        domains_obj = data.get("domains", {})
        scope_list  = domains_obj.get("content", []) if isinstance(domains_obj, dict) else []

        for scope in scope_list:
            type_id = (scope.get("type") or {}).get("id")
            if type_id not in allowed_ids:
                continue

            endpoint = scope.get("endpoint", "")
            if not endpoint:
                continue

            clean = (
                endpoint.lstrip("*.")
                        .replace("https://", "")
                        .replace("http://", "")
                        .split("/")[0]
                        .strip()
            )
            if clean and "." in clean:
                domains.append(clean)

        return list(dict.fromkeys(domains))

    def _matches_filters(self, item, only_private, max_reports, only_new):
        if only_private:
            conf_id = (item.get("confidentialityLevel") or {}).get("id", 4)
            if conf_id not in self.PRIVATE_CONFIDENTIALITY_IDS:
                return False

        if max_reports is not None:
            if item.get("totalSubmissions", 0) > max_reports:
                return False

        if only_new:
            from datetime import datetime, timezone, timedelta
            launched = item.get("publicLaunchDate") or item.get("createdAt")
            if launched:
                try:
                    dt = datetime.fromisoformat(str(launched).replace("Z", "+00:00"))
                    if dt < datetime.now(timezone.utc) - timedelta(days=90):
                        return False
                except (ValueError, TypeError):
                    pass

        return True

    def _build_url(self, detail_url: str, handle: str) -> str:
        try:
            if "redirect=" in detail_url:
                redirect = detail_url.split("redirect=")[-1]
                path = redirect.rstrip("/")
                if path.endswith("/detail"):
                    path = path[:-len("/detail")]
                return f"https://app.intigriti.com/researcher{path}/detail"
        except Exception:
            pass
        return f"https://app.intigriti.com/researcher/programs/{handle}/detail"