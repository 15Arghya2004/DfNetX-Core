import logging

logger = logging.getLogger("dfnetx.investigation.mitre_analyzer")

# Standard 14 MITRE tactics in kill chain order
MITRE_TACTICS = [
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
    "Impact"
]

class MitreAnalyzer:
    def analyze(self, threat_findings: list) -> dict:
        """
        Extracts MITRE mapping details and computes matrix coverage.
        
        Parameters:
            threat_findings : list of alerts
            
        Returns:
            dict: MITRE mapping metrics
        """
        techniques = set()
        technique_details = []  # List of {technique_id, name} dicts
        stages = set()
        seen_technique_ids = set()

        for alert in threat_findings:
            # Support both mitre_techniques (str list) and mitre_data ({technique_id, name} list)
            alert_techs = alert.get("mitre_techniques") or []
            alert_stages = alert.get("mitre_stages") or []

            # Also read mitre_data — the actual field written by EventStore
            mitre_data = alert.get("mitre_data") or []
            if isinstance(mitre_data, list):
                for m in mitre_data:
                    if isinstance(m, dict):
                        tid = m.get("technique_id") or m.get("id") or ""
                        name = m.get("name") or m.get("technique_name") or ""
                        if tid and tid not in seen_technique_ids:
                            seen_technique_ids.add(tid)
                            techniques.add(tid)
                            technique_details.append({"technique_id": tid, "name": name})
                    elif isinstance(m, str) and m:
                        techniques.add(m)

            for tech in alert_techs:
                if tech and tech not in seen_technique_ids:
                    seen_technique_ids.add(tech)
                    techniques.add(tech)
            for stage in alert_stages:
                if stage:
                    stages.add(stage)

        # Calculate coverage over 14 stages
        coverage_pct = (len(stages) / len(MITRE_TACTICS) * 100) if len(MITRE_TACTICS) > 0 else 0.0

        return {
            "mapped_techniques": sorted(list(techniques)),
            "technique_details": technique_details,
            "primary_technique": technique_details[0]["technique_id"] if technique_details else "",
            "primary_tactic": stages and sorted(list(stages))[0] or "",
            "mapped_stages": sorted(list(stages)),
            "total_techniques_count": len(techniques),
            "total_stages_count": len(stages),
            "matrix_coverage_percentage": round(coverage_pct, 1),
            "tactics_ordered": [t for t in MITRE_TACTICS if t in stages]
        }
