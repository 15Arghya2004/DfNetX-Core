import hashlib
import logging

logger = logging.getLogger("dfnetx.investigation.evidence_graph")

class EvidenceGraph:
    def build(self, source_ip: str, threat_findings: list, incident_id: str = None) -> dict:
        """
        Builds a comprehensive relationship graph for the incident.

        Parameters:
            source_ip       : Attacker IP
            threat_findings : List of threat alerts
            incident_id     : Optional investigation incident identifier

        Returns:
            dict: Graph containing nodes and edges
        """
        nodes = []
        edges = []
        seen_nodes = set()

        # Add primary attacker node
        if source_ip:
            nodes.append({
                "id": source_ip,
                "label": f"Attacker IP: {source_ip}",
                "type": "attacker",
                "group": "threat_actor"
            })
            seen_nodes.add(source_ip)

        # Add incident root node if available
        if incident_id and incident_id != source_ip:
            nodes.append({
                "id": incident_id,
                "label": f"Incident: {incident_id}",
                "type": "incident",
                "group": "case"
            })
            seen_nodes.add(incident_id)
            if source_ip:
                edges.append({
                    "from": incident_id,
                    "to": source_ip,
                    "label": "attacker"
                })

        for alert in threat_findings or []:
            alert_id = alert.get("alert_id") or alert.get("id")
            rule_name = alert.get("rule_name", "Unknown Rule")
            host = alert.get("affected_host") or alert.get("host") or "unknown"
            origin = alert.get("generic_origin") or alert.get("origin")
            alert_node_id = str(alert_id) if alert_id else None

            # 1. Add Alert Node
            if alert_node_id and alert_node_id not in seen_nodes:
                nodes.append({
                    "id": alert_node_id,
                    "label": f"Alert: {rule_name}",
                    "type": "alert",
                    "group": "rules",
                    "severity": alert.get("severity", "low"),
                    "risk": alert.get("risk_score", 0),
                    "origin": origin,
                    "generic_origin": alert.get("generic_origin")
                })
                seen_nodes.add(alert_node_id)
                if source_ip:
                    edges.append({
                        "from": source_ip,
                        "to": alert_node_id,
                        "label": "triggered"
                    })
                if incident_id and incident_id != source_ip:
                    edges.append({
                        "from": incident_id,
                        "to": alert_node_id,
                        "label": "contains"
                    })

            # 2. Add Target Host Node
            if host and host != "unknown" and host not in seen_nodes:
                nodes.append({
                    "id": host,
                    "label": f"Host: {host}",
                    "type": "host",
                    "group": "infrastructure"
                })
                seen_nodes.add(host)
            if alert_node_id and host and host != "unknown":
                edges.append({
                    "from": alert_node_id,
                    "to": host,
                    "label": "affected"
                })

            # 3. Add Origin Node
            if origin:
                origin_id = f"origin-{hashlib.sha256(str(origin).encode('utf-8')).hexdigest()[:12]}"
                if origin_id not in seen_nodes:
                    nodes.append({
                        "id": origin_id,
                        "label": f"Origin: {origin}",
                        "type": "origin",
                        "group": "source_metadata",
                        "origin_value": origin
                    })
                    seen_nodes.add(origin_id)
                if alert_node_id:
                    edges.append({
                        "from": alert_node_id,
                        "to": origin_id,
                        "label": "origin"
                    })

            # 4. Add MITRE Techniques as separate Nodes
            techs = alert.get("mitre_techniques") or alert.get("mitre_data") or []
            for tech in techs:
                tech_id = None
                tech_label = None
                if isinstance(tech, dict):
                    tech_id = tech.get("technique_id") or tech.get("id") or tech.get("name")
                    tech_label = tech.get("name") or tech_id
                else:
                    tech_id = str(tech)
                    tech_label = str(tech)

                if tech_id and tech_id not in seen_nodes:
                    nodes.append({
                        "id": tech_id,
                        "label": f"MITRE Technique: {tech_label}",
                        "type": "technique",
                        "group": "mitre_attack"
                    })
                    seen_nodes.add(tech_id)
                if alert_node_id and tech_id:
                    edges.append({
                        "from": alert_node_id,
                        "to": tech_id,
                        "label": "maps_to"
                    })

        return {
            "nodes": nodes,
            "edges": edges
        }
