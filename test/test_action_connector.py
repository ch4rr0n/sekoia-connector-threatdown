# tests/test_action_connector.py
"""
Tests unitaires pour les 4 actions SEKOIA ThreatDown.
Stratégie : mock du ThreatDownClient injecté via la propriété `client`.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock

from threatdown.action_connector import (
    IsolateEndpoint,
    ReleaseEndpoint,
    ScanEndpoint,
    DeleteThreat,
    EndpointArguments,
    ThreatArguments,
    JobResult,
)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_action(cls, mock_client, module_config):
    """
    Instancie une action SEKOIA sans passer par le SDK complet.
    On bypasse le constructeur du SDK via __new__ et on injecte
    manuellement `module` et `_client`.
    """
    action = cls.__new__(cls)
    action.module = module_config
    action._client = mock_client
    # Neutralise les appels log/error du SDK
    action.log   = MagicMock()
    action.error = MagicMock()
    return action


# ── IsolateEndpoint ───────────────────────────────────────────────────────────

class TestIsolateEndpoint:
    def test_run_returns_job_result(self, mock_client, module_config):
        mock_client.isolate_endpoint.return_value = {"id": "job-isolate", "status": "created"}
        action = _make_action(IsolateEndpoint, mock_client, module_config)
        args   = EndpointArguments(machine_id="machine-abc")

        result = action.run(args)

        assert result["job_id"] == "job-isolate"
        assert result["status"] == "created"
        assert result["machine_id"] == "machine-abc"
        assert result["threat_id"] is None

    def test_run_calls_client_with_correct_machine_id(self, mock_client, module_config):
        mock_client.isolate_endpoint.return_value = {"id": "j", "status": "created"}
        action = _make_action(IsolateEndpoint, mock_client, module_config)

        action.run(EndpointArguments(machine_id="machine-xyz"))

        mock_client.isolate_endpoint.assert_called_once_with("machine-xyz")

    def test_run_calls_error_on_exception(self, mock_client, module_config):
        mock_client.isolate_endpoint.side_effect = RuntimeError("API down")
        action = _make_action(IsolateEndpoint, mock_client, module_config)

        action.run(EndpointArguments(machine_id="m-fail"))

        action.error.assert_called_once()
        assert "m-fail" in action.error.call_args[0][0]

    def test_run_logs_info_on_success(self, mock_client, module_config):
        mock_client.isolate_endpoint.return_value = {"id": "j-log", "status": "created"}
        action = _make_action(IsolateEndpoint, mock_client, module_config)

        action.run(EndpointArguments(machine_id="m-log"))

        assert action.log.call_count >= 2  # début + confirmation job_id


# ── ReleaseEndpoint ───────────────────────────────────────────────────────────

class TestReleaseEndpoint:
    def test_run_returns_job_result(self, mock_client, module_config):
        mock_client.release_endpoint.return_value = {"id": "job-release", "status": "created"}
        action = _make_action(ReleaseEndpoint, mock_client, module_config)

        result = action.run(EndpointArguments(machine_id="machine-def"))

        assert result["job_id"] == "job-release"
        assert result["machine_id"] == "machine-def"

    def test_run_calls_client_with_correct_machine_id(self, mock_client, module_config):
        mock_client.release_endpoint.return_value = {"id": "j", "status": "created"}
        action = _make_action(ReleaseEndpoint, mock_client, module_config)

        action.run(EndpointArguments(machine_id="machine-release"))

        mock_client.release_endpoint.assert_called_once_with("machine-release")

    def test_run_calls_error_on_exception(self, mock_client, module_config):
        mock_client.release_endpoint.side_effect = ConnectionError("timeout")
        action = _make_action(ReleaseEndpoint, mock_client, module_config)

        action.run(EndpointArguments(machine_id="m-fail"))

        action.error.assert_called_once()


# ── ScanEndpoint ──────────────────────────────────────────────────────────────

class TestScanEndpoint:
    def test_run_returns_job_result(self, mock_client, module_config):
        mock_client.scan_endpoint.return_value = {"id": "job-scan", "status": "queued"}
        action = _make_action(ScanEndpoint, mock_client, module_config)

        result = action.run(EndpointArguments(machine_id="machine-scan"))

        assert result["job_id"] == "job-scan"
        assert result["status"] == "queued"

    def test_run_calls_client_with_correct_machine_id(self, mock_client, module_config):
        mock_client.scan_endpoint.return_value = {"id": "j", "status": "created"}
        action = _make_action(ScanEndpoint, mock_client, module_config)

        action.run(EndpointArguments(machine_id="machine-s"))

        mock_client.scan_endpoint.assert_called_once_with("machine-s")

    def test_run_calls_error_on_exception(self, mock_client, module_config):
        mock_client.scan_endpoint.side_effect = ValueError("bad id")
        action = _make_action(ScanEndpoint, mock_client, module_config)

        action.run(EndpointArguments(machine_id="m-fail"))

        action.error.assert_called_once()


# ── DeleteThreat ──────────────────────────────────────────────────────────────

class TestDeleteThreat:
    def test_run_returns_job_result(self, mock_client, module_config):
        mock_client.delete_threat.return_value = {"id": "job-delete", "status": "created"}
        action = _make_action(DeleteThreat, mock_client, module_config)

        result = action.run(ThreatArguments(threat_id="threat-001"))

        assert result["job_id"] == "job-delete"
        assert result["threat_id"] == "threat-001"
        assert result["machine_id"] is None

    def test_run_calls_client_with_correct_threat_id(self, mock_client, module_config):
        mock_client.delete_threat.return_value = {"id": "j", "status": "created"}
        action = _make_action(DeleteThreat, mock_client, module_config)

        action.run(ThreatArguments(threat_id="threat-xyz"))

        mock_client.delete_threat.assert_called_once_with("threat-xyz")

    def test_run_calls_error_on_exception(self, mock_client, module_config):
        mock_client.delete_threat.side_effect = RuntimeError("not found")
        action = _make_action(DeleteThreat, mock_client, module_config)

        action.run(ThreatArguments(threat_id="threat-fail"))

        action.error.assert_called_once()
        assert "threat-fail" in action.error.call_args[0][0]


# ── JobResult model ───────────────────────────────────────────────────────────

class TestJobResult:
    def test_job_result_valid(self):
        jr = JobResult(job_id="j-1", status="created", machine_id="m-1", threat_id=None)
        assert jr.job_id == "j-1"

    def test_job_result_missing_required_field(self):
        with pytest.raises(Exception):
            JobResult(status="created")  # job_id manquant

    def test_job_result_serializes_to_dict(self):
        jr = JobResult(job_id="j-2", status="done", machine_id=None, threat_id="t-1")
        d = jr.dict()
        assert isinstance(d, dict)
        assert d["job_id"] == "j-2"


# ── _job_result helper ────────────────────────────────────────────────────────

class TestJobResultHelper:
    """Teste la méthode utilitaire _job_result de BaseThreatDownAction."""

    def test_uses_id_field(self, mock_client, module_config):
        action = _make_action(IsolateEndpoint, mock_client, module_config)
        result = action._job_result({"id": "abc", "status": "running"}, machine_id="m-1")
        assert result["job_id"] == "abc"

    def test_falls_back_to_job_id_field(self, mock_client, module_config):
        action = _make_action(IsolateEndpoint, mock_client, module_config)
        result = action._job_result({"job_id": "xyz", "status": "done"})
        assert result["job_id"] == "xyz"

    def test_unknown_id_defaults_to_unknown(self, mock_client, module_config):
        action = _make_action(IsolateEndpoint, mock_client, module_config)
        result = action._job_result({"status": "created"})
        assert result["job_id"] == "unknown"
