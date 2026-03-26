# action_connector.py

from pydantic.v1 import BaseModel, Field
from sekoia_automation.action import Action

from .threatdown_client import ThreatDownClient
from .intake_connector import ThreatDownModuleConfiguration


# ── Modèles d'arguments (un par action) ──────────────────────────────────────

class EndpointArguments(BaseModel):
    machine_id: str = Field(..., description="ID de la machine ThreatDown cible")

class ThreatArguments(BaseModel):
    threat_id: str = Field(..., description="ID de la menace ThreatDown cible")


# ── Modèles de résultats ──────────────────────────────────────────────────────

class JobResult(BaseModel):
    job_id:  str = Field(..., description="ID du job créé par ThreatDown")
    status:  str = Field(..., description="Statut initial du job")
    machine_id: str | None = Field(None, description="Machine concernée")
    threat_id:  str | None = Field(None, description="Menace concernée")


# ── Classe de base partagée ───────────────────────────────────────────────────

class BaseThreatDownAction(Action):
    """
    Fournit un client ThreatDown initialisé à partir
    de la configuration du module SEKOIA.
    """
    module: ThreatDownModuleConfiguration  # injecté par le SDK

    @property
    def client(self) -> ThreatDownClient:
        if not hasattr(self, "_client"):
            self._client = ThreatDownClient(
                account_id=self.module.account_id,
                client_id=self.module.client_id,
                client_secret=self.module.client_secret,
            )
        return self._client

    def _job_result(self, response: dict, machine_id=None, threat_id=None) -> dict:
        """Normalise la réponse API en JobResult sérialisable."""
        return JobResult(
            job_id=response.get("id", response.get("job_id", "unknown")),
            status=response.get("status", "created"),
            machine_id=machine_id,
            threat_id=threat_id,
        ).dict()


# ── Action 1 : Isoler un endpoint ─────────────────────────────────────────────

class IsolateEndpoint(BaseThreatDownAction):
    name = "Isolate Endpoint"
    description = "Isole un endpoint du réseau via ThreatDown."
    results_model = JobResult

    def run(self, arguments: EndpointArguments) -> dict:
        self.log(f"Isolation de l'endpoint {arguments.machine_id}", level="info")
        try:
            resp = self.client.isolate_endpoint(arguments.machine_id)
            result = self._job_result(resp, machine_id=arguments.machine_id)
            self.log(f"Job d'isolation créé : {result['job_id']}", level="info")
            return result
        except Exception as exc:
            self.error(f"Échec de l'isolation ({arguments.machine_id}) : {exc}")


# ── Action 2 : Lever la quarantaine ──────────────────────────────────────────

class ReleaseEndpoint(BaseThreatDownAction):
    name = "Release Endpoint"
    description = "Lève l'isolation réseau d'un endpoint ThreatDown."
    results_model = JobResult

    def run(self, arguments: EndpointArguments) -> dict:
        self.log(f"Levée d'isolation : {arguments.machine_id}", level="info")
        try:
            resp = self.client.release_endpoint(arguments.machine_id)
            result = self._job_result(resp, machine_id=arguments.machine_id)
            self.log(f"Job de libération créé : {result['job_id']}", level="info")
            return result
        except Exception as exc:
            self.error(f"Échec de la libération ({arguments.machine_id}) : {exc}")


# ── Action 3 : Lancer un scan ────────────────────────────────────────────────

class ScanEndpoint(BaseThreatDownAction):
    name = "Scan Endpoint"
    description = "Lance un scan de menaces sur un endpoint ThreatDown."
    results_model = JobResult

    def run(self, arguments: EndpointArguments) -> dict:
        self.log(f"Lancement d'un scan sur {arguments.machine_id}", level="info")
        try:
            resp = self.client.scan_endpoint(arguments.machine_id)
            result = self._job_result(resp, machine_id=arguments.machine_id)
            self.log(f"Job de scan créé : {result['job_id']}", level="info")
            return result
        except Exception as exc:
            self.error(f"Échec du scan ({arguments.machine_id}) : {exc}")


# ── Action 4 : Supprimer une menace ──────────────────────────────────────────

class DeleteThreat(BaseThreatDownAction):
    name = "Delete Threat"
    description = "Supprime définitivement une menace en quarantaine ThreatDown."
    results_model = JobResult

    def run(self, arguments: ThreatArguments) -> dict:
        self.log(f"Suppression de la menace {arguments.threat_id}", level="info")
        try:
            resp = self.client.delete_threat(arguments.threat_id)
            result = self._job_result(resp, threat_id=arguments.threat_id)
            self.log(f"Job de suppression créé : {result['job_id']}", level="info")
            return result
        except Exception as exc:
            self.error(f"Échec de la suppression ({arguments.threat_id}) : {exc}")