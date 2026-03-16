import requests
from concurrent.futures import ThreadPoolExecutor, as_completed


class HackerOne:
    BASE_URL = "https://api.hackerone.com/v1"

    def __init__(self, api_key: str, username: str):
        self._auth    = (username, api_key)
        self._session = requests.Session()

    def fetch_programs(
        self,
        limit: int              = 30,
        program_type: str       = "web",
        only_private: bool      = False,
        max_reports: int | None = None,
        only_new: bool          = False,
    ) -> list[dict]:

        candidates, page = [], 1
        while len(candidates) < limit * 2:
            resp = self._session.get(
                f"{self.BASE_URL}/hackers/programs",
                auth=self._auth,
                params={"page[size]": 100, "page[number]": page},
                timeout=10,
            )
            resp.raise_for_status()
            data = resp.json().get("data", [])
            if not data:
                break

            for item in data:
                attrs  = item.get("attributes", {})
                # ✅ FIXED: use handle string, NOT numeric id
                handle = attrs.get("handle") or item.get("id", "")
                if self._matches_filters(attrs, only_private, max_reports, only_new):
                    candidates.append((handle, attrs))

            page += 1
            if len(data) < 100:
                break

        candidates = candidates[:limit * 2]
        if not candidates:
            return []

        results = []
        with ThreadPoolExecutor(max_workers=8) as pool:
            future_to_candidate = {
                pool.submit(self._get_domains, handle, attrs, program_type): (handle, attrs)
                for handle, attrs in candidates
            }
            for future in as_completed(future_to_candidate):
                handle, attrs = future_to_candidate[future]
                try:
                    domains = future.result()
                except Exception as e:
                    print(f"[H1] scope error {handle}: {e}")
                    continue

                if program_type != "any" and not domains:
                    continue

                results.append({
                    "name":         attrs.get("name", handle),
                    "handle":       handle,
                    "platform":     "hackerone",
                    "domains":      domains,
                    "url":          f"https://hackerone.com/{handle}",
                    "managed":      attrs.get("managed_program", False),
                    "report_count": attrs.get("number_of_reports_for_user", 0),
                    "launched_at":  attrs.get("started_accepting_at", ""),
                })

                if len(results) >= limit:
                    break

        return results[:limit]

    def _get_domains(self, handle: str, attrs: dict, program_type: str) -> list[str]:
        domains = self._extract_domains(attrs, program_type)
        if not domains:
            domains = self._fetch_scope(handle, program_type)
        return domains

    def _fetch_scope(self, handle: str, program_type: str) -> list[str]:
        """Paginate through structured_scopes for a program."""
        all_scopes, page = [], 1
        while True:
            try:
                resp = self._session.get(
                    f"{self.BASE_URL}/hackers/programs/{handle}/structured_scopes",
                    auth=self._auth,
                    params={"page[number]": page},
                    timeout=8,
                )
                if not resp.ok:
                    break
                data = resp.json().get("data", [])
                all_scopes.extend(data)
                # Check if there's a next page
                if not resp.json().get("links", {}).get("next"):
                    break
                page += 1
            except Exception:
                break

        attrs = {"structured_scope": [
            {
                "asset_type":       s.get("attributes", {}).get("asset_type"),
                "asset_identifier": s.get("attributes", {}).get("asset_identifier"),
            }
            for s in all_scopes
        ]}
        return self._extract_domains(attrs, program_type)

    def _matches_filters(self, attrs, only_private, max_reports, only_new):
        if only_private and attrs.get("state") != "soft_launched":
            return False
        if max_reports is not None:
            if attrs.get("number_of_reports_for_user", 0) > max_reports:
                return False
        if only_new:
            from datetime import datetime, timezone, timedelta
            launched = attrs.get("started_accepting_at")
            if launched:
                try:
                    dt = datetime.fromisoformat(launched.replace("Z", "+00:00"))
                    if dt < datetime.now(timezone.utc) - timedelta(days=90):
                        return False
                except ValueError:
                    pass
        return True

    def _extract_domains(self, attrs: dict, program_type: str = "web") -> list[str]:
        type_map = {
            "web":    {"URL", "WILDCARD"},
            "mobile": {"GOOGLE_PLAY_APP_ID", "OTHER_APK", "APPLE_STORE_APP_ID"},
            "any":    {"URL", "WILDCARD", "GOOGLE_PLAY_APP_ID", "OTHER_APK", "APPLE_STORE_APP_ID"},
        }
        allowed = type_map.get(program_type, type_map["web"])
        domains = []
        for scope in attrs.get("structured_scope", []):
            if scope.get("asset_type") not in allowed:
                continue
            asset = scope.get("asset_identifier", "")
            if not asset:
                continue
            clean = (
                asset.lstrip("*.")
                     .replace("https://", "")
                     .replace("http://", "")
                     .split("/")[0]
                     .strip()
            )
            if clean and "." in clean:
                domains.append(clean)
        return list(dict.fromkeys(domains))