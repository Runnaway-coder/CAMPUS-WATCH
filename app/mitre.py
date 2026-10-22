"""MITRE ATT&CK context for CampusWatch's built-in detections.

Mapping is intentionally conservative: a technique is attached only where the observed
signal genuinely corresponds to it. Upstream NDR/EDR rules keep their own taxonomy and
receive no invented mapping here.
"""

from __future__ import annotations

from typing import TypedDict


class Technique(TypedDict):
    tactic: str
    technique: str
    technique_id: str
    url: str


TECHNIQUES: dict[str, Technique] = {
    "PORT_SCAN": {
        "tactic": "Discovery",
        "technique": "Network Service Discovery",
        "technique_id": "T1046",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "NETWORK_BRUTE_FORCE": {
        "tactic": "Credential Access",
        "technique": "Brute Force",
        "technique_id": "T1110",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "AUTH_FAILURE": {
        "tactic": "Credential Access",
        "technique": "Brute Force",
        "technique_id": "T1110",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "ARP_CONFLICT": {
        "tactic": "Collection",
        "technique": "Adversary-in-the-Middle",
        "technique_id": "T1557",
        "url": "https://attack.mitre.org/techniques/T1557/",
    },
    "DNS_ANOMALY": {
        "tactic": "Command and Control",
        "technique": "Application Layer Protocol: DNS",
        "technique_id": "T1071.004",
        "url": "https://attack.mitre.org/techniques/T1071/004/",
    },
    "EGRESS_VOLUME": {
        "tactic": "Exfiltration",
        "technique": "Exfiltration Over Alternative Protocol",
        "technique_id": "T1048",
        "url": "https://attack.mitre.org/techniques/T1048/",
    },
    "WIFI_DEAUTH": {
        "tactic": "Impact",
        "technique": "Network Denial of Service",
        "technique_id": "T1498",
        "url": "https://attack.mitre.org/techniques/T1498/",
    },
    "UNREGISTERED_AP": {
        "tactic": "Initial Access",
        "technique": "Hardware Additions",
        "technique_id": "T1200",
        "url": "https://attack.mitre.org/techniques/T1200/",
    },
}


def technique_for(rule_id: str | None) -> Technique | None:
    if not rule_id:
        return None
    return TECHNIQUES.get(str(rule_id).upper())
