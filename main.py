# main.py — version finale alignée avec les manifests
from sekoia_automation.module import Module
from threatdown.intake_connector import ThreatDownIntakeConnector
from threatdown.action_connector import (
    IsolateEndpoint, ReleaseEndpoint, ScanEndpoint, DeleteThreat
)

if __name__ == "__main__":
    module = Module()
    module.register(ThreatDownIntakeConnector, "intake-threatdown")
    module.register(IsolateEndpoint,  "isolate-endpoint")
    module.register(ReleaseEndpoint,  "release-endpoint")
    module.register(ScanEndpoint,     "scan-endpoint")
    module.register(DeleteThreat,     "delete-threat")
    module.run()