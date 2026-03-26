# intake_connector.py

import json
import time
from datetime import datetime, timezone

from pydantic.v1 import BaseModel, Field
from sekoia_automation.connector import Connector, DefaultConnectorConfiguration
from sekoia_automation.storage import PersistentJSON

from .threatdown_client import ThreatDownClient


# ── Configuration exposée dans l'UI SEKOIA ────────────────────────────────────

class ThreatDownModuleConfiguration(BaseModel):
    """Paramètres du module — saisis une fois, partagés par tous les connecteurs."""
    account_id:    str = Field(..., description="ThreatDown Account ID")
    client_id:     str = Field(..., description="OAuth2 Client ID")
    client_secret: str = Field(..., description="OAuth2 Client Secret", secret=True)


class ThreatDownIntakeConfiguration(DefaultConnectorConfiguration):
    """Paramètres propres à cette instance d'intake."""
    polling_interval: int = Field(
        default=60,
        description="Intervalle de collecte en secondes",
    )
    collect_detections: bool = Field(default=True,  description="Collecter les détections")
    collect_endpoints:  bool = Field(default=True,  description="Collecter l'inventaire endpoints")
    collect_quarantine: bool = Field(default=True,  description="Collecter les menaces en quarantaine")
    collect_audit:      bool = Field(default=False, description="Collecter les événements d'audit")


# ── Connecteur principal ───────────────────────────────────────────────────────

class ThreatDownIntakeConnector(Connector):
    """
    Pull Intake SEKOIA pour ThreatDown (Malwarebytes Nebula).
    Collecte détections, endpoints, quarantaine et audit, puis pousse
    les événements vers SEKOIA via push_events_to_intakes().
    """

    name = "ThreatDownIntakeConnector"
    module: ThreatDownModuleConfiguration          # injecté par le SDK
    configuration: ThreatDownIntakeConfiguration   # injecté par le SDK

    # Clés utilisées dans le checkpoint persisté
    _CURSOR_KEYS = ("detections", "endpoints", "quarantine", "audit")

    def run(self) -> None:
        self.log(message="ThreatDown Intake connector started", level="info")

        client = ThreatDownClient(
            account_id=self.module.account_id,
            client_id=self.module.client_id,
            client_secret=self.module.client_secret,
        )

        # PersistentJSON : survit aux redémarrages du conteneur SEKOIA
        with PersistentJSON("threatdown_cursors.json") as cursors:
            for key in self._CURSOR_KEYS:
                cursors.setdefault(key, "")  # initialise si premier démarrage

        while self.running:
            try:
                self._collect_cycle(client)
            except Exception as exc:
                self.log(message=f"Erreur lors de la collecte : {exc}", level="error")

            time.sleep(self.configuration.polling_interval)

    # ── Cycle de collecte ──────────────────────────────────────────────────────

    def _collect_cycle(self, client: ThreatDownClient) -> None:
        cfg = self.configuration

        if cfg.collect_detections:
            self._ingest(client, "detections", client.get_detections, "detection")

        if cfg.collect_endpoints:
            self._ingest(client, "endpoints", client.get_endpoints, "endpoint")

        if cfg.collect_quarantine:
            self._ingest(client, "quarantine", client.get_quarantine, "quarantine")

        if cfg.collect_audit:
            self._ingest(client, "audit", client.get_audit_events, "audit")

    def _ingest(self, client, cursor_key: str, fetch_fn, event_type: str) -> None:
        """
        Tire tous les événements via le générateur paginé,
        filtre ceux déjà vus (via cursor), normalise, et pousse.
        """
        events = []

        with PersistentJSON("threatdown_cursors.json") as cursors:
            last_seen = cursors.get(cursor_key, "")
            new_cursor = last_seen

            for item in fetch_fn():
                # Normalisation : on enveloppe chaque event avec des métadonnées
                event = self._normalize(item, event_type)

                # Déduplication basique sur l'id de l'item
                item_id = item.get("id", "")
                if item_id and item_id <= last_seen:
                    continue  # déjà ingéré

                events.append(json.dumps(event))

                # Mise à jour du curseur vers le plus grand id vu
                if item_id > new_cursor:
                    new_cursor = item_id

            if events:
                self.push_events_to_intakes(events=events)
                self.log(
                    message=f"[{event_type}] {len(events)} événement(s) ingérés",
                    level="info",
                )
                cursors[cursor_key] = new_cursor

    # ── Normalisation ──────────────────────────────────────────────────────────

    def _normalize(self, item: dict, event_type: str) -> dict:
        """
        Enveloppe l'événement brut ThreatDown dans une structure
        homogène pour le parser SEKOIA (ECS-friendly).
        """
        return {
            "event": {
                "type":    event_type,
                "created": datetime.now(tz=timezone.utc).isoformat(),
                "provider": "ThreatDown",
            },
            "threatdown": item,   # payload brut conservé intégralement
        }