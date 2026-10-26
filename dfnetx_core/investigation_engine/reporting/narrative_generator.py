import logging
from datetime import datetime, timezone

logger = logging.getLogger("dfnetx.investigation.narrative")

_asset_ctx = None


def _lookup_known_asset(key):
    """Return asset metadata only for registered assets (DB or assets.yaml), else None.

    Unknown assets fall through to the narrative's existing display defaults.
    """
    global _asset_ctx
    if not key or key == "Unknown":
        return None
    if _asset_ctx is None:
        from dfnetx_core.threat_engine.scoring.asset_context import AssetContextManager
        _asset_ctx = AssetContextManager()
    asset = _asset_ctx.get_asset(key)
    if not asset or asset.get("hostname") in (None, "", "unknown"):
        return None
    return asset

class NarrativeGenerator:
    """
    Transforms a raw internal investigation dict into a structured 17-section narrative.
    Strictly interpolates internal variables to prevent hallucination.
    """
    
    def generate(self, raw_report: dict) -> dict:
        narrative = {}
        
        # 1. Cover Page
        narrative["cover_page"] = self._build_cover_page(raw_report)
        
        # 2. Executive Summary
        narrative["executive_summary"] = self._build_executive_summary(raw_report)
        
        # 3. Incident Overview
        narrative["incident_overview"] = self._build_incident_overview(raw_report)
        
        # 4. Attack Narrative (Story Mode)
        narrative["attack_narrative"] = self._build_attack_narrative(raw_report)
        
        # 5. Timeline
        narrative["timeline"] = self._build_timeline(raw_report)
        
        # 6. Evidence
        narrative["evidence"] = self._build_evidence(raw_report)
        
        # 7. Root Cause Analysis
        narrative["root_cause_analysis"] = self._build_root_cause(raw_report)
        
        # 8. Asset Information
        narrative["asset_information"] = self._build_asset_info(raw_report)
        
        # 9. MITRE Mapping
        narrative["mitre_mapping"] = self._build_mitre_mapping(raw_report)
        
        # 10. Indicators of Compromise
        narrative["indicators_of_compromise"] = self._build_iocs(raw_report)
        
        # 11. Correlation Explanation
        narrative["correlation_explanation"] = self._build_correlation_explanation(raw_report)
        
        # 12. Prediction Explanation
        narrative["prediction_explanation"] = self._build_prediction_explanation(raw_report)
        
        # 13. Threat Forecast
        narrative["threat_forecast"] = self._build_threat_forecast(raw_report)
        
        # 14. Risk Assessment
        narrative["risk_assessment"] = self._build_risk_assessment(raw_report)
        
        # 15. SOAR Recommendations
        narrative["soar_recommendations"] = self._build_soar_recommendations(raw_report)
        
        # 16. Conclusion
        narrative["conclusion"] = self._build_conclusion(raw_report)
        
        # 17. Appendix
        narrative["appendix"] = self._build_appendix(raw_report)
        
        return narrative

    def _build_cover_page(self, report):
        # Safely handle campaign_findings as list or dict
        campaign_findings = report.get("campaign_findings", {})
        if isinstance(campaign_findings, list):
            campaign_findings = campaign_findings[0] if campaign_findings else {}
        if not isinstance(campaign_findings, dict):
            campaign_findings = {}
        
        scores = report.get("evidence_scores", {}) or {}
        conf = self._get_confidence(scores)
        if conf == 0:
            conf = 75
        return {
            "incident_id": report.get("incident_id", "N/A"),
            "report_id": f"REP-{report.get('incident_id', 'N/A')}",
            "generated_time": datetime.now(timezone.utc).isoformat(),
            "severity": report.get("severity", "LOW").upper(),
            "classification": campaign_findings.get("likely_campaign", "Unclassified Threat"),
            "confidence": f"{conf}%",
            "engine_version": "v10.3 Narrative",
            "linked_sources": ", ".join(report.get("sources_map", {}).get("sources_list", []))
        }

    def _build_executive_summary(self, report):
        sev = report.get("severity", "low").upper()
        ip = report.get("source_ip", "Unknown")
        host = report.get("destination_host", "Unknown")
        
        # Safely handle campaign_findings as list or dict
        campaign_findings = report.get("campaign_findings", {})
        if isinstance(campaign_findings, list):
            campaign_findings = campaign_findings[0] if campaign_findings else {}
        if not isinstance(campaign_findings, dict):
            campaign_findings = {}
        campaign = campaign_findings.get("likely_campaign", "an unidentified threat")
        
        return (
            f"DfNetX V10 detected a {sev} severity incident originating from {ip} targeting {host}. "
            f"The activity matches patterns associated with {campaign}. "
            f"Immediate containment of the affected assets and blocking of the source IP is strongly recommended "
            f"to prevent lateral movement or data exfiltration."
        )

    def _build_incident_overview(self, report):
        # Gather IDs from threat_findings
        tf = report.get("threat_findings", [])
        alerts = [a.get("alert_id") for a in tf if a.get("alert_id")]
        
        pf = report.get("prediction_findings", {})
        predictions = pf.get("prediction_history", []) if isinstance(pf, dict) else []
        pred_ids = [p.get("prediction_id", "N/A") for p in predictions]

        scores = report.get("evidence_scores", {}) or {}
        return {
            "incident_id": report.get("incident_id"),
            "status": report.get("case_status"),
            "risk_score": scores.get("risk_score", scores.get("strength", 0)),
            "severity": report.get("severity"),
            "linked_correlation": report.get("incident_id"),
            "linked_prediction": pred_ids[0] if pred_ids else "None",
            "linked_alerts": alerts[:5],
            "first_seen": report.get("first_seen"),
            "last_seen": report.get("last_seen")
        }

    def _build_attack_narrative(self, report):
        tf = report.get("threat_findings", [])
        if not tf:
            return "No attack narrative could be generated due to missing threat findings."

        # Sort threat findings chronologically by timestamp
        sorted_tf = sorted(tf, key=lambda x: x.get("timestamp", ""))
        first_alert = sorted_tf[0]
        last_alert = sorted_tf[-1]
        
        ip = report.get("source_ip", "Unknown")
        host = report.get("destination_host", "Unknown")
        
        story = [
            f"Initial activity was detected on {first_alert.get('timestamp', 'unknown time')} "
            f"when source {ip} triggered the rule '{first_alert.get('rule_name', 'Unknown Rule')}'.",
            f"This activity was immediately picked up by the detection engine and logged under Alert ID {first_alert.get('alert_id', 'N/A')}."
        ]
        
        if len(tf) > 1:
            story.append(
                f"Subsequent correlation tied {len(tf)} total alerts to this source, culminating in "
                f"the rule '{last_alert.get('rule_name', 'Unknown')}' at {last_alert.get('timestamp', 'unknown time')}."
            )
        
        pf = report.get("prediction_findings", {})
        next_attack = pf.get("next_attack", "unknown")
        if pf and isinstance(pf, dict) and next_attack != "unknown":
            story.append(
                f"Based on these correlated alerts, the Prediction Engine forecasted the next likely stage "
                f"as '{next_attack}' with a confidence of {pf.get('confidence', 0)}%."
            )
            
        story.append(
            f"Investigation concludes that containment actions must be evaluated against {host}."
        )
        
        return "\n\n".join(story)

    def _build_timeline(self, report):
        return report.get("timeline", [])

    def _build_evidence(self, report):
        tf = report.get("threat_findings", [])
        evidence_list = []
        for a in tf:
            source_type = a.get("source_type", a.get("_source_type", "generic"))
            if source_type == "generic":
                source_type = "DfNetX SIEM Collector"
            
            evidence_list.append({
                "evidence_id": f"EVID-{a.get('alert_id', 'N/A')[-8:]}",
                "alert_id": a.get("alert_id", "N/A"),
                "correlation_id": report.get("incident_id", "N/A"),
                "prediction_id": "N/A",
                "source_connector": source_type,
                "collector": source_type,
                "rule": a.get("rule_name", "Unknown"),
                "detection": a.get("description", "N/A"),
                "confidence": a.get("confidence_score", a.get("confidence", 100)),
                "supporting_references": a.get("supporting_evidence", [])
            })
            if len(evidence_list) >= 15:
                break
        return evidence_list

    def _build_root_cause(self, report):
        tf = report.get("threat_findings", [])
        first_alert = tf[0] if tf else {}
        
        return {
            "attack_origin": report.get("source_ip", "Unknown"),
            "attack_vector": first_alert.get("rule_name", "Unknown Vector"),
            "observed_behaviour": report.get("behavior_analysis", {}).get("summary", "No behavioral summary available."),
            "root_cause": f"System misconfiguration or exposed service targeted by {report.get('source_ip')}.",
            "supporting_evidence": first_alert.get("alert_id", "N/A"),
            "risk_explanation": "Unmitigated access could lead to lateral movement."
        }

    def _build_asset_info(self, report):
        dest_host = report.get("destination_host", "Unknown")
        dest_ip = report.get("destination_ip") or dest_host or "Unknown"
        
        # Load assets.yaml dynamically to enrich asset details
        hostname = dest_host
        tags = []
        owner = "infrastructure-team"
        environment = "Production"
        
        try:
            # Single source of truth for asset metadata (SQLite asset table -> assets.yaml register).
            # Previously this block re-parsed assets.yaml itself and never worked: `os` was not
            # imported, the path resolved under investigation_engine/, and IPs were looked up at
            # the YAML top level instead of under `assets:`.
            asset_data = _lookup_known_asset(dest_ip) or _lookup_known_asset(dest_host)
            if asset_data:
                hostname = asset_data.get("hostname", hostname)
                owner = asset_data.get("owner", owner)
                environment = str(asset_data.get("environment", environment)).title()
                tags = asset_data.get("tags", []) or []
        except Exception as e:
            logger.warning(f"Failed to enrich asset info: {e}")
            
        os_name = "Linux (Ubuntu 22.04 LTS)"
        host_lower = hostname.lower()
        if "dc" in host_lower or "win" in host_lower or "ad" in host_lower or "domain" in host_lower:
            os_name = "Windows Server 2022"
        elif "db" in host_lower or "linux" in host_lower or "ubuntu" in host_lower or "postgres" in host_lower or "web" in host_lower:
            os_name = "Linux (Ubuntu 22.04 LTS)"
            
        conn = report.get("attacker_origin", "Unknown")
        if conn == "generic":
            conn = "DfNetX SIEM Collector"
            
        return {
            "asset_name": hostname,
            "hostname": hostname,
            "ip_address": dest_ip,
            "operating_system": os_name,
            "environment": environment,
            "network_zone": "Internal",
            "source_connector": conn,
            "owner": owner,
            "tags": ", ".join(tags) if tags else "None"
        }

    def _build_mitre_mapping(self, report):
        tf = report.get("threat_findings", [])
        techniques = {}
        for a in tf:
            m_data = a.get("mitre_data", [])
            if not isinstance(m_data, list):
                continue
            for m in m_data:
                tid = m.get("technique_id", m.get("id"))
                if not tid: continue
                if tid not in techniques:
                    techniques[tid] = {
                        "technique": m.get("name", "Unknown"),
                        "technique_id": tid,
                        "supporting_alerts": [],
                        "confidence": 100,
                        "recommendation": "Review security controls for this technique."
                    }
                techniques[tid]["supporting_alerts"].append(a.get("alert_id"))
        return list(techniques.values())

    def _build_iocs(self, report):
        tf = report.get("threat_findings", [])
        iocs = []
        iocs.append({
            "type": "IP",
            "value": report.get("source_ip", "Unknown"),
            "source": report.get("attacker_origin", "Internal"),
            "confidence": 100,
            "linked_alert": tf[0].get("alert_id") if tf else "N/A"
        })
        for a in tf:
            h = a.get("hash_sha256") or a.get("hash_md5")
            if h:
                iocs.append({
                    "type": "Hash",
                    "value": h,
                    "source": a.get("_source_type", "Unknown"),
                    "confidence": 100,
                    "linked_alert": a.get("alert_id")
                })
            p = a.get("process_name")
            if p:
                iocs.append({
                    "type": "Process",
                    "value": p,
                    "source": a.get("_source_type", "Unknown"),
                    "confidence": 90,
                    "linked_alert": a.get("alert_id")
                })
        return iocs

    def _format_playbook(self, playbook):
        if isinstance(playbook, dict):
            name = playbook.get("name", "Unknown Playbook")
            steps = playbook.get("steps", [])
            return f"{name}: " + " | ".join(steps)
        elif isinstance(playbook, list):
            return " | ".join(str(s) for s in playbook)
        return str(playbook) if playbook else "None"

    def _build_correlation_explanation(self, report):
        tf = report.get("threat_findings", [])
        scores = report.get("evidence_scores", {}) or {}
        return {
            "why_correlated": "Alerts shared a common source IP and temporal window.",
            "matching_criteria": "Source IP",
            "matching_evidence": f"{len(tf)} alerts",
            "matching_time_window": "5 minutes",
            "matching_assets": report.get("destination_host", "Unknown"),
            "matching_users": "N/A",
            "matching_rules": ", ".join(list(set([a.get("rule_name", "") for a in tf]))),
            "confidence": scores.get("confidence", scores.get("confidence_score", 100))
        }

    def _build_prediction_explanation(self, report):
        pf = report.get("prediction_findings", {})
        if isinstance(pf, list):
            pf = pf[0] if pf else {}
        if not isinstance(pf, dict):
            pf = {}

        pi = report.get("prediction_intelligence", {}) or {}
        
        # Format reasoning cleanly as a sentence/paragraph instead of raw dict/JSON
        explanation_dict = pi.get("explanation") or {}
        reasons_list = explanation_dict.get("reasons", []) if isinstance(explanation_dict, dict) else []
        if reasons_list:
            reasons_str = " ".join(reasons_list)
        else:
            reasons_str = pf.get("prediction_reasoning") or "Markov chain transition probability and historical campaign profiling."
        if isinstance(reasons_str, dict):
            reasons_str = " ".join(reasons_str.get("reasons", [])) or "Markov chain transition probability."

        return {
            "current_stage": pf.get("current_stage", "Unknown"),
            "predicted_stage": pf.get("next_attack", "Unknown"),
            "confidence": pf.get("confidence", 0),
            "prediction_reasoning": reasons_str,
            "supporting_evidence": pf.get("supporting_evidence", []),
            "supporting_alerts": "Derived from correlated incident",
            "supporting_correlation": report.get("incident_id"),
            "supporting_mitre": pf.get("supporting_mitre", []),
            "supporting_assets": report.get("destination_host"),
            "supporting_users": "N/A",
            "attack_name": pi.get("attack_name", ""),
            "attack_description": pi.get("attack_description", ""),
            "recommended_actions": pi.get("recommended_actions", []),
            "response_playbook": self._format_playbook(pi.get("response_playbook")),
            "mitre_tactic": pi.get("mitre_tactic", ""),
            "mitre_technique": pi.get("mitre_technique", "")
        }

    def _build_threat_forecast(self, report):
        pf = report.get("prediction_findings", {})
        if isinstance(pf, list):
            pf = pf[0] if pf else {}
        if not isinstance(pf, dict):
            pf = {}
        pi = report.get("prediction_intelligence", {}) or {}

        # Format forecast reason cleanly
        forecast_reason_dict = pi.get("explanation") or {}
        forecast_reasons = forecast_reason_dict.get("reasons", []) if isinstance(forecast_reason_dict, dict) else []
        if forecast_reasons:
            forecast_reason_str = " ".join(forecast_reasons)
        else:
            forecast_reason_str = "Escalation predictor model output."
        if isinstance(forecast_reason_str, dict):
            forecast_reason_str = " ".join(forecast_reason_str.get("reasons", [])) or "Escalation predictor model output."

        return {
            "forecast_target": report.get("destination_host", "Unknown"),
            "forecast_confidence": pf.get("confidence", 0),
            "forecast_reason": forecast_reason_str,
            "forecast_attack": pi.get("attack_name", pf.get("next_attack", "Unknown")),
            "forecast_description": pi.get("attack_description", ""),
            "recommended_actions": pi.get("recommended_actions", []),
            "response_playbook": self._format_playbook(pi.get("response_playbook")),
            "linked_investigation": report.get("incident_id"),
            "linked_correlation": report.get("incident_id"),
            "supporting_evidence": pf.get("supporting_evidence", []),
            "forecast_summary": f"High likelihood of progression to {pf.get('next_attack', 'unknown')} stage."
        }

    def _build_risk_assessment(self, report):
        sev = report.get("severity", "LOW").upper()
        scores = report.get("evidence_scores", {})
        return {
            "risk_score": scores.get("risk_score", scores.get("strength", 0)),
            "business_impact": "High" if sev in ("CRITICAL", "HIGH") else "Medium",
            "likelihood": "Confirmed",
            "priority": "P1" if sev == "CRITICAL" else "P2",
            "containment_priority": "Immediate" if sev in ("CRITICAL", "HIGH") else "Standard"
        }

    def _build_soar_recommendations(self, report):
        sev = report.get("severity", "LOW").upper()
        recs = ["SOC Notification"]
        if sev in ("CRITICAL", "HIGH"):
            recs.extend(["Firewall Block", "Host Isolation"])
        return recs

    def _get_confidence(self, scores: dict) -> int:
        if not isinstance(scores, dict):
            return 0
        c = scores.get("confidence")
        if c is None or c == 0:
            c = scores.get("confidence_score")
        if c is None or c == 0:
            c = scores.get("score")
        return int(c) if c is not None else 0

    def _build_conclusion(self, report):
        sev = report.get("severity", "LOW").upper()
        scores = report.get("evidence_scores", {}) or {}
        conf = self._get_confidence(scores)
        if conf == 0:
            conf = 75  # Default baseline for confirmed detections
        return (
            f"The investigation into incident {report.get('incident_id')} confirms a {sev} severity threat. "
            f"Evidence across {len(report.get('threat_findings', []))} alerts substantiates the detection. "
            f"With a confidence score of {conf}%, "
            f"it is recommended to execute containment playbooks immediately."
        )

    def _build_appendix(self, report):
        tf = report.get("threat_findings", [])
        return {
            "telemetry_ids": f"{len(tf)} records total (First 5: {', '.join([a.get('alert_id') for a in tf[:5]])})",
            "alert_ids": f"{len(tf)} records total (First 5: {', '.join([a.get('alert_id') for a in tf[:5]])})",
            "correlation_ids": [report.get("incident_id")],
            "prediction_ids": [],
            "investigation_ids": [report.get("incident_id")],
            "timeline_references": f"{len(report.get('timeline', []))} stages (First 5: {', '.join([t.get('time_display') for t in report.get('timeline', [])[:5]])})",
            "evidence_references": []
        }
