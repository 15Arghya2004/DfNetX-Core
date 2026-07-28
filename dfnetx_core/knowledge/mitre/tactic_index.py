"""
dfnetx_core/knowledge/mitre/tactic_index.py

Maps MITRE tactic names to the ordered kill-chain position.
Used for stage ordering, progression display, and attack flow visualization.
"""
from typing import List, Optional

# Canonical ordered tactic list — matches AttackGraph.ALL_STAGES exactly
TACTIC_ORDER: List[str] = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command & Control",
    "Exfiltration",
    "Impact",
]

# MITRE tactic ID → display name mapping
TACTIC_ID_MAP: dict = {
    "TA0043": "Reconnaissance",
    "TA0042": "Resource Development",
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0011": "Command & Control",
    "TA0010": "Exfiltration",
    "TA0040": "Impact",
}

# Reverse: tactic name → MITRE tactic ID
TACTIC_NAME_TO_ID: dict = {v: k for k, v in TACTIC_ID_MAP.items()}

# Short descriptions per tactic for dashboard display
TACTIC_DESCRIPTIONS: dict = {
    "Reconnaissance":       "Adversary gathers information to plan future operations.",
    "Resource Development": "Adversary establishes resources to support operations.",
    "Initial Access":       "Adversary gains a foothold within the target environment.",
    "Execution":            "Adversary executes malicious code on the target system.",
    "Persistence":          "Adversary maintains access across restarts and credential changes.",
    "Privilege Escalation": "Adversary gains higher-level permissions on the system.",
    "Defense Evasion":      "Adversary avoids being detected by security controls.",
    "Credential Access":    "Adversary steals credentials to gain access to accounts.",
    "Discovery":            "Adversary learns about the environment after initial access.",
    "Lateral Movement":     "Adversary moves through the environment to reach targets.",
    "Collection":           "Adversary gathers data of interest to their objective.",
    "Command & Control":    "Adversary communicates with compromised systems covertly.",
    "Exfiltration":         "Adversary transfers stolen data out of the environment.",
    "Impact":               "Adversary disrupts, destroys, or manipulates systems and data.",
}


class TacticIndex:
    """
    Read-only index for MITRE ATT&CK tactic metadata.
    Provides ordering, ID mapping, and descriptions.
    """

    def get_tactic_position(self, tactic: str) -> int:
        """Return 1-based kill-chain position (1=Reconnaissance, 14=Impact). Returns 0 if unknown."""
        try:
            return TACTIC_ORDER.index(tactic) + 1
        except ValueError:
            return 0

    def get_tactic_id(self, tactic_name: str) -> Optional[str]:
        """Return MITRE tactic ID for a given tactic name, or None."""
        return TACTIC_NAME_TO_ID.get(tactic_name)

    def get_tactic_name(self, tactic_id: str) -> Optional[str]:
        """Return tactic display name for a MITRE tactic ID, or None."""
        return TACTIC_ID_MAP.get(tactic_id)

    def get_description(self, tactic: str) -> str:
        """Return human-readable description for a tactic."""
        return TACTIC_DESCRIPTIONS.get(tactic, "No description available.")

    def get_all_tactics(self) -> List[dict]:
        """Return all tactics in kill-chain order with metadata."""
        return [
            {
                "position":    idx + 1,
                "tactic":      name,
                "tactic_id":   TACTIC_NAME_TO_ID.get(name, ""),
                "description": TACTIC_DESCRIPTIONS.get(name, ""),
            }
            for idx, name in enumerate(TACTIC_ORDER)
        ]

    def get_next_tactic(self, current_tactic: str) -> Optional[str]:
        """Return the next tactic in kill-chain order, or None if terminal."""
        try:
            idx = TACTIC_ORDER.index(current_tactic)
            if idx + 1 < len(TACTIC_ORDER):
                return TACTIC_ORDER[idx + 1]
        except ValueError:
            pass
        return None

    def get_tactics_from(self, stage: str, steps: int = 3) -> List[str]:
        """Return up to `steps` subsequent tactics starting after `stage`."""
        try:
            idx = TACTIC_ORDER.index(stage)
            return TACTIC_ORDER[idx + 1: idx + 1 + steps]
        except ValueError:
            return []
