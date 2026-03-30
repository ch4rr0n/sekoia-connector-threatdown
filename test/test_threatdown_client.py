# tests/test_threatdown_client.py
"""
Tests unitaires pour ThreatDownClient.
Couvre : authentification OAuth2, retry sur 429, pagination, méthodes read/write.
"""

import time
import pytest
import requests
import requests_mock as req_mock_lib

from threatdown.threatdown_client import ThreatDownClient, TOKEN_URL, BASE_URL


# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_client() -> ThreatDownClient:
    return ThreatDownClient(
        account_id="acct-001",
        client_id="cid",
        client_secret="csecret",
    )


def _register_token(adapter, token="tok", expires_in=3600):
    """Enregistre un mock du endpoint OAuth2."""
    adapter.post(TOKEN_URL, json={"access_token": token, "expires_in": expires_in})


# ── Auth ──────────────────────────────────────────────────────────────────────

class TestAuth:
    def test_refresh_token_sets_token(self, requests_mock):
        _register_token(requests_mock, token="my-token")
        client = _make_client()
        client._refresh_token()

        assert client._token == "my-token"

    def test_refresh_token_sets_expiry(self, requests_mock):
        _register_token(requests_mock, expires_in=1800)
        client = _make_client()
        before = time.time()
        client._refresh_token()

        # expiry doit être dans ~1740 s (1800 - 60 de marge)
        assert client._token_expiry > before + 1700

    def test_headers_trigger_refresh_when_expired(self, requests_mock):
        _register_token(requests_mock, token="fresh-token")
        client = _make_client()
        client._token_expiry = 0  # force expiration

        headers = client.headers

        assert headers["Authorization"] == "Bearer fresh-token"
        assert headers["Account-Id"] == "acct-001"

    def test_headers_no_refresh_when_valid(self, requests_mock):
        """Si le token est encore valide, pas de requête OAuth2."""
        client = _make_client()
        client._token = "cached-token"
        client._token_expiry = time.time() + 3600

        headers = client.headers

        assert headers["Authorization"] == "Bearer cached-token"
        # Aucune requête vers TOKEN_URL ne doit avoir été faite
        assert requests_mock.call_count == 0

    def test_refresh_token_raises_on_http_error(self, requests_mock):
        requests_mock.post(TOKEN_URL, status_code=401)
        client = _make_client()

        with pytest.raises(requests.HTTPError):
            client._refresh_token()

    def test_basic_auth_encoding(self, requests_mock):
        """Vérifie que le header Authorization est bien du Basic base64."""
        import base64
        _register_token(requests_mock)
        client = _make_client()
        client._refresh_token()

        history = requests_mock.last_request
        auth_header = history.headers.get("Authorization", "")
        assert auth_header.startswith("Basic ")
        decoded = base64.b64decode(auth_header[6:]).decode()
        assert decoded == "cid:csecret"


# ── HTTP helpers ──────────────────────────────────────────────────────────────

class TestHttpHelpers:
    def _ready_client(self, requests_mock) -> ThreatDownClient:
        """Retourne un client avec token déjà injecté."""
        _register_token(requests_mock)
        client = _make_client()
        client._token = "tok"
        client._token_expiry = time.time() + 3600
        return client

    def test_get_returns_json(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.get(f"{BASE_URL}/test", json={"ok": True})

        result = client._get("/test")

        assert result == {"ok": True}

    def test_get_raises_on_4xx(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.get(f"{BASE_URL}/test", status_code=404)

        with pytest.raises(requests.HTTPError):
            client._get("/test")

    def test_post_returns_json(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.post(f"{BASE_URL}/action", json={"id": "job-1"})

        result = client._post("/action", {"key": "value"})

        assert result["id"] == "job-1"

    def test_get_retries_on_429(self, requests_mock):
        """Après N 429 consécutifs, _get doit lever RuntimeError."""
        client = self._ready_client(requests_mock)
        requests_mock.get(f"{BASE_URL}/test", status_code=429)

        with pytest.raises(RuntimeError, match="Rate limit"):
            client._get("/test")

    def test_post_retries_on_429(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.post(f"{BASE_URL}/test", status_code=429)

        with pytest.raises(RuntimeError, match="Rate limit"):
            client._post("/test", {})

    def test_get_succeeds_after_one_429(self, requests_mock):
        """Un seul 429 puis 200 → doit retourner le résultat."""
        client = self._ready_client(requests_mock)
        responses = [
            {"status_code": 429, "json": {}},
            {"status_code": 200, "json": {"data": "ok"}},
        ]
        requests_mock.get(f"{BASE_URL}/test", [responses[0], responses[1]])

        result = client._get("/test")

        assert result == {"data": "ok"}


# ── Pagination ────────────────────────────────────────────────────────────────

class TestPaginate:
    def _ready_client(self, requests_mock) -> ThreatDownClient:
        _register_token(requests_mock)
        client = _make_client()
        client._token = "tok"
        client._token_expiry = time.time() + 3600
        return client

    def test_paginate_single_page(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.post(f"{BASE_URL}/items", json={
            "items": [{"id": "a"}, {"id": "b"}],
            "next_cursor": "",
        })

        results = list(client._paginate("/items", "items"))

        assert len(results) == 2
        assert results[0]["id"] == "a"

    def test_paginate_multiple_pages(self, requests_mock):
        client = self._ready_client(requests_mock)
        responses = [
            {"json": {"items": [{"id": "1"}], "next_cursor": "cur-1"}},
            {"json": {"items": [{"id": "2"}], "next_cursor": ""}},
        ]
        requests_mock.post(f"{BASE_URL}/items", responses)

        results = list(client._paginate("/items", "items"))

        assert len(results) == 2

    def test_paginate_empty_response(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.post(f"{BASE_URL}/items", json={"items": [], "next_cursor": ""})

        results = list(client._paginate("/items", "items"))

        assert results == []


# ── Méthodes READ ─────────────────────────────────────────────────────────────

class TestReadMethods:
    def _ready_client(self, requests_mock) -> ThreatDownClient:
        _register_token(requests_mock)
        client = _make_client()
        client._token = "tok"
        client._token_expiry = time.time() + 3600
        return client

    @pytest.mark.parametrize("method,path,key,payload_key", [
        ("get_detections",  "/detections", "detections", "detections"),
        ("get_endpoints",   "/endpoints",  "endpoints",  "endpoints"),
        ("get_quarantine",  "/threats",    "threats",    "quarantine"),
        ("get_audit_events","/events",     "events",     "audit"),
    ])
    def test_read_method_yields_items(self, requests_mock, method, path, key, payload_key):
        client = self._ready_client(requests_mock)
        requests_mock.post(f"{BASE_URL}{path}", json={
            key: [{"id": "item-1"}], "next_cursor": ""
        })

        results = list(getattr(client, method)())

        assert len(results) == 1
        assert results[0]["id"] == "item-1"


# ── Méthodes WRITE ────────────────────────────────────────────────────────────

class TestWriteMethods:
    def _ready_client(self, requests_mock) -> ThreatDownClient:
        _register_token(requests_mock)
        client = _make_client()
        client._token = "tok"
        client._token_expiry = time.time() + 3600
        return client

    def test_isolate_endpoint(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.post(f"{BASE_URL}/endpoints/m-1/jobs", json={"id": "j-1", "status": "created"})

        result = client.isolate_endpoint("m-1")

        assert result["id"] == "j-1"
        assert requests_mock.last_request.json() == {"action": "isolate"}

    def test_release_endpoint(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.post(f"{BASE_URL}/endpoints/m-1/jobs", json={"id": "j-2", "status": "created"})

        client.release_endpoint("m-1")

        assert requests_mock.last_request.json() == {"action": "de-isolate"}

    def test_scan_endpoint(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.post(f"{BASE_URL}/endpoints/m-1/jobs", json={"id": "j-3", "status": "created"})

        client.scan_endpoint("m-1")

        assert requests_mock.last_request.json() == {"action": "scan"}

    def test_delete_threat(self, requests_mock):
        client = self._ready_client(requests_mock)
        requests_mock.post(f"{BASE_URL}/threats/th-1/jobs", json={"id": "j-4", "status": "created"})

        client.delete_threat("th-1")

        assert requests_mock.last_request.json() == {"action": "delete"}
