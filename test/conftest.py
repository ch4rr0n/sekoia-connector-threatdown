# tests/conftest.py

import pytest
from unittest.mock import MagicMock, patch


# ── Fixtures de configuration module ─────────────────────────────────────────

@pytest.fixture
def module_config():
    """Configuration du module ThreatDown (partagée par actions et intake)."""
    cfg = MagicMock()
    cfg.account_id    = "test-account-id"
    cfg.client_id     = "test-client-id"
    cfg.client_secret = "test-client-secret"
    return cfg


# ── Fixture client mocké ──────────────────────────────────────────────────────

@pytest.fixture
def mock_client():
    """ThreatDownClient entièrement mocké — aucun appel HTTP réel."""
    client = MagicMock()

    # Réponses par défaut pour les actions write
    default_job = {"id": "job-123", "status": "created"}
    client.isolate_endpoint.return_value  = default_job
    client.release_endpoint.return_value  = default_job
    client.scan_endpoint.return_value     = default_job
    client.delete_threat.return_value     = default_job

    # Réponses par défaut pour les reads (retourne un générateur)
    client.get_detections.return_value = iter([
        {"id": "det-1", "threat_name": "Trojan.Generic", "severity": "high"},
        {"id": "det-2", "threat_name": "Adware.Foo",     "severity": "low"},
    ])
    client.get_endpoints.return_value = iter([
        {"id": "ep-1", "hostname": "workstation-01"},
    ])
    client.get_quarantine.return_value = iter([
        {"id": "th-1", "name": "Ransomware.Bar"},
    ])
    client.get_audit_events.return_value = iter([
        {"id": "ev-1", "action": "login"},
    ])

    return client


# ── Données OAuth2 fictives ───────────────────────────────────────────────────

@pytest.fixture
def token_response():
    return {
        "access_token": "fake-bearer-token",
        "expires_in":   3600,
        "token_type":   "Bearer",
    }
