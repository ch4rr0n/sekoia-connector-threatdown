# tests/test_intake_connector.py
"""
Tests unitaires pour ThreatDownIntakeConnector.
Couvre : normalisation, déduplication par curseur,
         ingestion via push_events_to_intakes, et sélection des flux.
"""

import json
import pytest
from unittest.mock import MagicMock, patch, call

from threatdown.intake_connector import (
    ThreatDownIntakeConnector,
    ThreatDownIntakeConfiguration,
    ThreatDownModuleConfiguration,
)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_connector(mock_client, module_config, **cfg_kwargs):
    """
    Instancie ThreatDownIntakeConnector sans passer par le SDK complet.
    On injecte `module`, `configuration`, et on neutralise les méthodes SDK.
    """
    connector = ThreatDownIntakeConnector.__new__(ThreatDownIntakeConnector)
    connector.module = module_config
    connector.configuration = ThreatDownIntakeConfiguration(**cfg_kwargs)
    connector._client = mock_client   # inutilisé directement, mais cohérent
    connector.log   = MagicMock()
    connector.error = MagicMock()
    connector.push_events_to_intakes = MagicMock()
    connector.running = False  # empêche la boucle infinie de run()
    return connector


# ── Normalisation ─────────────────────────────────────────────────────────────

class TestNormalize:
    def test_normalize_wraps_item(self, mock_client, module_config):
        connector = _make_connector(mock_client, module_config)
        raw = {"id": "det-1", "threat_name": "Trojan.X"}

        result = connector._normalize(raw, "detection")

        assert result["threatdown"] == raw
        assert result["event"]["type"] == "detection"
        assert result["event"]["provider"] == "ThreatDown"

    def test_normalize_includes_created_timestamp(self, mock_client, module_config):
        connector = _make_connector(mock_client, module_config)
        result = connector._normalize({"id": "x"}, "endpoint")

        assert "created" in result["event"]
        # Vérifie que c'est bien un ISO 8601 avec timezone
        assert result["event"]["created"].endswith("+00:00")

    @pytest.mark.parametrize("event_type", ["detection", "endpoint", "quarantine", "audit"])
    def test_normalize_all_event_types(self, mock_client, module_config, event_type):
        connector = _make_connector(mock_client, module_config)
        result = connector._normalize({"id": "1"}, event_type)
        assert result["event"]["type"] == event_type


# ── Ingestion (_ingest) ───────────────────────────────────────────────────────

class TestIngest:
    def test_ingest_pushes_events(self, mock_client, module_config):
        """Des items non encore vus doivent être poussés."""
        connector = _make_connector(mock_client, module_config)
        items = [{"id": "a"}, {"id": "b"}]

        with patch("threatdown.intake_connector.PersistentJSON") as MockPJSON:
            _mock_cursors(MockPJSON, cursor_value="")
            connector._ingest(mock_client, "detections", lambda: iter(items), "detection")

        connector.push_events_to_intakes.assert_called_once()
        pushed = connector.push_events_to_intakes.call_args[1]["events"]
        assert len(pushed) == 2

    def test_ingest_skips_already_seen_items(self, mock_client, module_config):
        """Les items dont l'id ≤ last_seen ne doivent pas être repushés."""
        connector = _make_connector(mock_client, module_config)
        items = [{"id": "a"}, {"id": "b"}]

        with patch("threatdown.intake_connector.PersistentJSON") as MockPJSON:
            # Simule un curseur déjà positionné à "b" (le plus grand)
            _mock_cursors(MockPJSON, cursor_value="b")
            connector._ingest(mock_client, "detections", lambda: iter(items), "detection")

        # Aucun événement nouveau à pousser
        connector.push_events_to_intakes.assert_not_called()

    def test_ingest_updates_cursor_to_max_id(self, mock_client, module_config):
        """Le curseur doit être mis à jour vers l'id le plus grand vu."""
        connector = _make_connector(mock_client, module_config)
        items = [{"id": "a"}, {"id": "c"}, {"id": "b"}]
        cursors_dict = {}

        with patch("threatdown.intake_connector.PersistentJSON") as MockPJSON:
            _mock_cursors(MockPJSON, cursor_value="", writable_dict=cursors_dict)
            connector._ingest(mock_client, "detections", lambda: iter(items), "detection")

        # Le curseur doit être "c" (max lexicographique des ids)
        assert cursors_dict.get("detections") == "c"

    def test_ingest_items_are_valid_json(self, mock_client, module_config):
        """Chaque événement poussé doit être un JSON valide."""
        connector = _make_connector(mock_client, module_config)
        items = [{"id": "x", "data": {"nested": True}}]

        with patch("threatdown.intake_connector.PersistentJSON") as MockPJSON:
            _mock_cursors(MockPJSON, cursor_value="")
            connector._ingest(mock_client, "detections", lambda: iter(items), "detection")

        pushed = connector.push_events_to_intakes.call_args[1]["events"]
        for event_str in pushed:
            parsed = json.loads(event_str)
            assert "event" in parsed
            assert "threatdown" in parsed

    def test_ingest_empty_feed_does_not_push(self, mock_client, module_config):
        connector = _make_connector(mock_client, module_config)

        with patch("threatdown.intake_connector.PersistentJSON") as MockPJSON:
            _mock_cursors(MockPJSON, cursor_value="")
            connector._ingest(mock_client, "detections", lambda: iter([]), "detection")

        connector.push_events_to_intakes.assert_not_called()


# ── Cycle de collecte (_collect_cycle) ────────────────────────────────────────

class TestCollectCycle:
    def test_collect_cycle_calls_all_enabled_feeds(self, mock_client, module_config):
        connector = _make_connector(
            mock_client, module_config,
            collect_detections=True,
            collect_endpoints=True,
            collect_quarantine=True,
            collect_audit=True,
        )
        connector._ingest = MagicMock()

        connector._collect_cycle(mock_client)

        called_keys = [c.args[1] for c in connector._ingest.call_args_list]
        assert "detections" in called_keys
        assert "endpoints" in called_keys
        assert "quarantine" in called_keys
        assert "audit" in called_keys

    def test_collect_cycle_skips_disabled_feeds(self, mock_client, module_config):
        connector = _make_connector(
            mock_client, module_config,
            collect_detections=False,
            collect_endpoints=False,
            collect_quarantine=False,
            collect_audit=False,
        )
        connector._ingest = MagicMock()

        connector._collect_cycle(mock_client)

        connector._ingest.assert_not_called()

    def test_collect_cycle_only_detections(self, mock_client, module_config):
        connector = _make_connector(
            mock_client, module_config,
            collect_detections=True,
            collect_endpoints=False,
            collect_quarantine=False,
            collect_audit=False,
        )
        connector._ingest = MagicMock()

        connector._collect_cycle(mock_client)

        called_keys = [c.args[1] for c in connector._ingest.call_args_list]
        assert called_keys == ["detections"]


# ── Configuration ─────────────────────────────────────────────────────────────

class TestIntakeConfiguration:
    def test_defaults(self):
        cfg = ThreatDownIntakeConfiguration()
        assert cfg.polling_interval == 60
        assert cfg.collect_detections is True
        assert cfg.collect_endpoints  is True
        assert cfg.collect_quarantine is True
        assert cfg.collect_audit      is False

    def test_custom_values(self):
        cfg = ThreatDownIntakeConfiguration(
            polling_interval=120,
            collect_audit=True,
        )
        assert cfg.polling_interval == 120
        assert cfg.collect_audit is True


# ── Module configuration ──────────────────────────────────────────────────────

class TestModuleConfiguration:
    def test_all_fields_required(self):
        from pydantic.v1 import ValidationError
        with pytest.raises(ValidationError):
            ThreatDownModuleConfiguration()  # tous les champs sont requis

    def test_valid_config(self):
        cfg = ThreatDownModuleConfiguration(
            account_id="acct",
            client_id="cid",
            client_secret="csec",
        )
        assert cfg.account_id == "acct"


# ── Utilitaire interne ────────────────────────────────────────────────────────

def _mock_cursors(MockPJSON, cursor_value: str = "", writable_dict: dict = None):
    """
    Configure PersistentJSON pour simuler un context manager
    retournant un dict-like avec le curseur pré-positionné.
    """
    if writable_dict is None:
        writable_dict = {}

    class FakeDict(dict):
        def setdefault(self, key, default=None):
            if key not in self:
                self[key] = default
            return self[key]

    store = FakeDict()
    # Initialise les curseurs avec la valeur de test
    for key in ("detections", "endpoints", "quarantine", "audit"):
        store[key] = cursor_value

    # Reporte les écritures dans writable_dict si fourni
    original_setitem = store.__class__.__setitem__
    def tracked_setitem(self, k, v):
        original_setitem(self, k, v)
        writable_dict[k] = v
    store.__class__.__setitem__ = tracked_setitem

    cm = MagicMock()
    cm.__enter__ = MagicMock(return_value=store)
    cm.__exit__  = MagicMock(return_value=False)
    MockPJSON.return_value = cm
