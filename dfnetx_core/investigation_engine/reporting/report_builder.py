import os
import logging
import uuid
from datetime import datetime, timezone

# Import collectors
from dfnetx_core.investigation_engine.collectors.threat_collector import ThreatCollector
from dfnetx_core.investigation_engine.collectors.context_collector import ContextCollector
from dfnetx_core.investigation_engine.collectors.campaign_collector import CampaignCollector
from dfnetx_core.investigation_engine.collectors.prediction_collector import PredictionCollector
from dfnetx_core.investigation_engine.collectors.response_collector import ResponseCollector
from dfnetx_core.investigation_engine.collectors.rule_studio_collector import RuleStudioCollector

# Import analyzers
from dfnetx_core.investigation_engine.analyzers.timeline_analyzer import TimelineAnalyzer
from dfnetx_core.investigation_engine.analyzers.attacker_behavior_analyzer import AttackerBehaviorAnalyzer
from dfnetx_core.investigation_engine.analyzers.mitre_analyzer import MitreAnalyzer
from dfnetx_core.investigation_engine.analyzers.campaign_analyzer import CampaignAnalyzer
from dfnetx_core.investigation_engine.analyzers.escalation_analyzer import EscalationAnalyzer
from dfnetx_core.investigation_engine.analyzers.evidence_analyzer import EvidenceAnalyzer
from dfnetx_core.investigation_engine.analyzers.attack_path_analyzer import AttackPathAnalyzer
from dfnetx_core.investigation_engine.analyzers.threat_layer_analyzer import ThreatLayerAnalyzer

# Import evidence builders
from dfnetx_core.investigation_engine.evidence.evidence_graph import EvidenceGraph
from dfnetx_core.investigation_engine.evidence.attack_chain_builder import AttackChainBuilder
from dfnetx_core.investigation_engine.evidence.artifact_mapper import ArtifactMapper
from dfnetx_core.investigation_engine.evidence.source_tracker import SourceTracker
from dfnetx_core.investigation_engine.evidence.evidence_score import EvidenceScorer
from dfnetx_core.investigation_engine.reporting.narrative_generator import NarrativeGenerator

logger = logging.getLogger("dfnetx.investigation.report_builder")

class ReportBuilder:
    def __init__(self, project_root=None):
        self.root = project_root
        self.threat_coll = ThreatCollector()
        self.context_coll = ContextCollector()
        self.campaign_coll = CampaignCollector()
        self.pred_coll = PredictionCollector()
        self.resp_coll = ResponseCollector()
        self.rule_coll = RuleStudioCollector(project_root)

        self.timeline_anz = TimelineAnalyzer()
        self.behavior_anz = AttackerBehaviorAnalyzer()
        self.mitre_anz = MitreAnalyzer()
        self.campaign_anz = CampaignAnalyzer()
        self.escalation_anz = EscalationAnalyzer()
        self.evidence_anz = EvidenceAnalyzer()
        self.path_anz = AttackPathAnalyzer()
        self.layer_anz = ThreatLayerAnalyzer()

        self.graph_bld = EvidenceGraph()
        self.chain_bld = AttackChainBuilder()
        self.artifact_map = ArtifactMapper()
        self.src_track = SourceTracker()
        self.scorer = EvidenceScorer()

    def build_report(self, source_ip: str, incident_id: str = None) -> dict:
        """
        Coordinates collection and analysis, returning the master report payload.
        """
        logger.info(f"Assembling incident report for {source_ip}...")
        
        # 1. Generate IDs and baseline dates
        if not incident_id:
            date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
            rand_hex = uuid.uuid4().hex[:6].upper()
            incident_id = f"INC-{date_str}-{rand_hex}"
            
        created_at = datetime.now(timezone.utc).isoformat()

        # 2. Trigger Collectors safely
        try:
            threat_findings = self.threat_coll.collect(source_ip) or []
        except Exception as e:
            logger.warning("ThreatCollector failed for %s: %s", source_ip, e)
            threat_findings = []

        try:
            context_findings = self.context_coll.collect(source_ip) or {}
        except Exception as e:
            logger.warning("ContextCollector failed for %s: %s", source_ip, e)
            context_findings = {}

        try:
            campaign_findings = self.campaign_coll.collect(source_ip) or {}
        except Exception as e:
            logger.warning("CampaignCollector failed for %s: %s", source_ip, e)
            campaign_findings = {}

        try:
            prediction_findings = self.pred_coll.collect(source_ip) or {}
        except Exception as e:
            logger.warning("PredictionCollector failed for %s: %s", source_ip, e)
            prediction_findings = {}

        # Enrich prediction findings with SKB/Prediction Intelligence if available
        prediction_intelligence = {}
        try:
            if prediction_findings:
                from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
                prediction_intelligence = PredictionIntelligenceLayer().enrich(prediction_findings)
        except Exception as e:
            logger.warning("Prediction Intelligence enrichment failed for %s: %s", source_ip, e)
            prediction_intelligence = {}

        # Resolve affected host from threat findings for response collection
        affected_host = "unknown"
        if threat_findings:
            for tf in threat_findings:
                candidate = (
                    tf.get("affected_host")
                    or tf.get("destination_host")
                    or tf.get("destination_ip")
                    or tf.get("dest_ip")
                    or tf.get("dst_ip")
                    or tf.get("dest_hostname")
                )
                if candidate and candidate != "unknown":
                    affected_host = candidate
                    break
            
        try:
            response_findings = self.resp_coll.collect(source_ip, affected_host) or {}
        except Exception as e:
            logger.warning("ResponseCollector failed for %s: %s", source_ip, e)
            response_findings = {}

        # Collect rule details for all unique triggered rules
        unique_rule_ids = set()
        for alert in threat_findings:
            rule_id = alert.get("rule_id")
            if rule_id:
                unique_rule_ids.add(rule_id)
        
        rule_studio_findings = []
        for rid in unique_rule_ids:
            try:
                rule_info = self.rule_coll.collect(rid)
                if rule_info:
                    rule_studio_findings.append(rule_info)
            except Exception as e:
                logger.warning("RuleStudioCollector failed for rule %s: %s", rid, e)

        # 3. Trigger Analyzers
        timeline = self.timeline_anz.analyze(threat_findings, response_findings)
        behavior = self.behavior_anz.analyze(context_findings, threat_findings)
        mitre = self.mitre_anz.analyze(threat_findings)
        campaign = self.campaign_anz.analyze(campaign_findings)
        escalation = self.escalation_anz.analyze(prediction_findings)
        evidence = self.evidence_anz.analyze(threat_findings)
        path = self.path_anz.analyze(source_ip, threat_findings)
        
        layer_trace = self.layer_anz.analyze(
            threat_findings, context_findings, campaign_findings, 
            prediction_findings, response_findings, rule_studio_findings
        )

        # 4. Trigger Evidence Builders
        graph = self.graph_bld.build(source_ip, threat_findings, incident_id=incident_id)
        attack_chain = self.chain_bld.build(threat_findings)
        artifacts = self.artifact_map.map_artifacts(threat_findings)
        sources = self.src_track.track_sources(threat_findings)
        scores = self.scorer.calculate_scores(threat_findings)

        # Persist evidence lineage graph for incident traceability
        try:
            from dfnetx_core.storage.evidence_graph_store import EvidenceGraphService
            EvidenceGraphService().build_and_persist(source_ip, threat_findings, incident_id=incident_id)
        except Exception as e:
            logger.warning("[ReportBuilder] EvidenceGraph persistence failed for %s: %s", source_ip, e)

        # 5. Resolve general metadata
        severity = "LOW"
        if threat_findings:
            # Get maximum severity in threat findings
            max_sev = max([a.get("severity", "low") for a in threat_findings], 
                          key=lambda x: {"informational":0,"low":1,"medium":2,"high":3,"critical":4}.get(x.lower(), 0))
            severity = max_sev.upper()
            
        first_seen = context_findings.get("first_seen", "unknown")
        last_seen = context_findings.get("last_seen", "unknown")

        summary = (
            f"Incident {incident_id} detected for source {source_ip} with severity {severity}. "
            f"{len(threat_findings)} alert(s) were correlated and analyzed for this investigation."
        )
        evidence = [
            {
                "alert_id": a.get("alert_id"),
                "rule_name": a.get("rule_name"),
                "source_type": a.get("source_type"),
                "risk_score": a.get("risk_score", 0)
            }
            for a in threat_findings
        ]
        
        if threat_findings:
            if first_seen == "unknown":
                first_seen = threat_findings[0].get("timestamp")
            if last_seen == "unknown":
                last_seen = threat_findings[-1].get("timestamp")

        attacker_origin = "unknown"
        if sources.get("sources_list"):
            attacker_origin = sources["sources_list"][0]

        # 6. Construct Master Payload
        master_report = {
            "incident_id": incident_id,
            "severity": severity,
            "source_ip": source_ip,
            "destination_host": affected_host,
            "destination_ip": affected_host,
            "attacker_origin": attacker_origin,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "created_at": created_at,
            "case_status": "OPEN",
            "assigned_analyst": "unassigned",
            "resolution_notes": "",
            # Primary threat/alert findings
            "threat_findings": threat_findings,
            "alerts": threat_findings,  # Backward compatibility alias for API routes
            "context_findings": context_findings,
            "campaign_findings": campaign_findings,
            "prediction_findings": prediction_findings,
            "prediction_intelligence": prediction_intelligence,
            "response_findings": response_findings,
            "rule_studio_findings": rule_studio_findings,
            "timeline": timeline,
            "behavior_analysis": behavior,
            "mitre_mapping": mitre,
            "campaign_analysis": campaign,
            "prediction_analysis": escalation,
            "evidence_analysis": evidence,
            "attack_path": path,
            "layer_trace": layer_trace,
            "evidence_graph": graph,
            "attack_chain": attack_chain,
            "artifacts_map": artifacts,
            "sources_map": sources,
            "evidence_scores": scores,
            # Explainability decision tree fields
            "correlation_explanation": {
                "timeline": timeline.get("stages", []) if isinstance(timeline, dict) else [],
                "behavior": behavior.get("observed_behaviors", []) if isinstance(behavior, dict) else [],
                "context": context_findings.get("context_notes", "") if isinstance(context_findings, dict) else ""
            },
            "prediction_explanation": {
                "reasoning": escalation.get("escalation_reason", "") if isinstance(escalation, dict) else "",
                "confidence": prediction_findings.get("confidence", 0) if isinstance(prediction_findings, dict) else 0,
                "probability": prediction_findings.get("probability", 0) if isinstance(prediction_findings, dict) else 0,
                "supporting_indicators": prediction_findings.get("indicators", []) if isinstance(prediction_findings, dict) else []
            },
            "threat_forecast": {
                "predicted_next_stage": prediction_findings.get("next_attack", "Unknown") if isinstance(prediction_findings, dict) else "Unknown",
                "probability": prediction_findings.get("probability", 0) if isinstance(prediction_findings, dict) else 0,
                "mitre_technique": mitre.get("primary_technique", "") if isinstance(mitre, dict) else "",
                "mitre_tactic": mitre.get("primary_tactic", "") if isinstance(mitre, dict) else ""
            }
        }
        
        return master_report
