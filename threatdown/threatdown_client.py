# threatdown_client.py

import time
import base64
import requests
from dataclasses import dataclass, field
from typing import Generator, Any

TOKEN_URL = "https://api.malwarebytes.com/oauth2/token"
BASE_URL  = "https://api.malwarebytes.com/nebula/v1"

@dataclass
class ThreatDownClient:
    account_id:    str
    client_id:     str
    client_secret: str
    _token:        str = field(default="", repr=False)
    _token_expiry: float = field(default=0.0, repr=False)

    # ── Auth ──────────────────────────────────────────────
    def _refresh_token(self) -> None:
        """OAuth2 client_credentials → Bearer token."""
        credentials = base64.b64encode(
            f"{self.client_id}:{self.client_secret}".encode()
        ).decode()
        resp = requests.post(
            TOKEN_URL,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": f"Basic {credentials}",
            },
            data={"grant_type": "client_credentials", "scope": "read write execute"},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
        self._token = data["access_token"]
        self._token_expiry = time.time() + data.get("expires_in", 3600) - 60

    @property
    def headers(self) -> dict:
        if time.time() >= self._token_expiry:
            self._refresh_token()
        return {
            "Authorization": f"Bearer {self._token}",
            "Account-Id":    self.account_id,
            "Content-Type":  "application/json",
        }

    # ── HTTP helpers (avec retry 429) ─────────────────────
    def _get(self, path: str, params: dict = None) -> dict:
        for attempt in range(5):
            r = requests.get(f"{BASE_URL}{path}", headers=self.headers,
                             params=params, timeout=15)
            if r.status_code == 429:
                time.sleep(2 ** attempt)
                continue
            r.raise_for_status()
            return r.json()
        raise RuntimeError("Rate limit persistant après 5 tentatives")

    def _post(self, path: str, body: dict) -> dict:
        for attempt in range(5):
            r = requests.post(f"{BASE_URL}{path}", headers=self.headers,
                              json=body, timeout=15)
            if r.status_code == 429:
                time.sleep(2 ** attempt)
                continue
            r.raise_for_status()
            return r.json()
        raise RuntimeError("Rate limit persistant après 5 tentatives")

    # ── Pagination générique ──────────────────────────────
    def _paginate(self, path: str, key: str,
                  page_size: int = 1000) -> Generator[Any, None, None]:
        """Itère sur tous les résultats via next_cursor."""
        cursor = ""
        while True:
            data = self._post(path, {"next_cursor": cursor, "page_size": page_size})
            for item in data.get(key, []):
                yield item
            cursor = data.get("next_cursor", "")
            if not cursor:
                break

    # ── READ endpoints ────────────────────────────────────
    def get_detections(self):
        return self._paginate("/detections", "detections")

    def get_endpoints(self):
        return self._paginate("/endpoints", "endpoints")

    def get_quarantine(self):
        return self._paginate("/threats", "threats")

    def get_audit_events(self):
        return self._paginate("/events", "events")

    # ── WRITE endpoints ───────────────────────────────────
    def isolate_endpoint(self, machine_id: str) -> dict:
        return self._post(f"/endpoints/{machine_id}/jobs",
                          {"action": "isolate"})

    def release_endpoint(self, machine_id: str) -> dict:
        return self._post(f"/endpoints/{machine_id}/jobs",
                          {"action": "de-isolate"})

    def scan_endpoint(self, machine_id: str) -> dict:
        return self._post(f"/endpoints/{machine_id}/jobs",
                          {"action": "scan"})

    def delete_threat(self, threat_id: str) -> dict:
        return self._post(f"/threats/{threat_id}/jobs",
                          {"action": "delete"})