"""
dfnetx_core/threat_engine/engine.py
DfNetXThreatEngine — V7 unified wrapper.
Fixes all import paths to use the dfnetx_core package namespace.
"""
import os
import sys
import uuid
import time
import logging
import threading
from datetime import datetime, timezone

logger = logging.getLogger("dfnetx.threat_engine")

_runtime_profile_lock = threading.Lock()
_runtime_profile_samples = []


def _record_profile_sample(stage: str, duration_ms: float, event_id: str = None, metadata: dict = None) -> None:
    with _runtime_profile_lock:
        _runtime_profile_samples.append({
            "stage": stage,
            "duration_ms": round(duration_ms, 3),
            "event_id": event_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": metadata or {},
        })
        if len(_runtime_profile_samples) > 400:
            del _runtime_profile_samples[:-200]


def get_runtime_profile_summary(limit: int = 100) -> dict:
    with _runtime_profile_lock:
        samples = list(_runtime_profile_samples)[-limit:]
    by_stage = {}
    for sample in samples:
        stage = sample["stage"]
        entry = by_stage.setdefault(stage, {"count": 0, "total_ms": 0.0, "max_ms": 0.0})
        entry["count"] += 1
        entry["total_ms"] += sample["duration_ms"]
        entry["max_ms"] = max(entry["max_ms"], sample["duration_ms"])
    summary = {}
    for stage, values in by_stage.items():
        summary[stage] = {
            "count": values["count"],
            "avg_ms": round(values["total_ms"] / values["count"], 3),
            "max_ms": round(values["max_ms"], 3),
        }
    return summary

from dfnetx_core.threat_engine.rdf_runtime.rdf_loader import RDFLoader
from dfnetx_core.threat_engine.rules.registry import CRSRegistry as RDFRegistry
from dfnetx_core.threat_engine.rdf_runtime.rdf_executor import RDFExecutor
from dfnetx_core.threat_engine.rdf_runtime.rdf_cache import RDFRuleCache
from dfnetx_core.threat_engine.rdf_runtime.rdf_hot_reload import RDFHotReloader
from dfnetx_core.threat_engine.detection.matcher import EventMatcher
from dfnetx_core.threat_engine.detection.behavioral_detector import BehavioralDetector
from dfnetx_core.threat_engine.detection.anomaly_detector import AnomalyDetector
from dfnetx_core.threat_engine.correlation.sequence_engine import SequenceEngine
from dfnetx_core.threat_engine.correlation.threshold_engine import ThresholdEngine
from dfnetx_core.threat_engine.correlation.attack_chain_engine import AttackChainEngine
from dfnetx_core.threat_engine.scoring.risk_calculator import RiskCalculator
from dfnetx_core.threat_engine.scoring.threat_context import ThreatContextManager
from dfnetx_core.threat_engine.scoring.asset_context import AssetContextManager
from dfnetx_core.threat_engine.storytelling.attack_story import AttackStoryGenerator
from dfnetx_core.threat_engine.storytelling.timeline_builder import TimelineBuilder
from dfnetx_core.threat_engine.response.response_dispatcher import ResponseDispatcher
from dfnetx_core.threat_engine.response.action_builder import SOARActionBuilder
from dfnetx_core.threat_engine.crisis.crisis_mode import CrisisModeController
from dfnetx_core.threat_engine.context.context_manager import ContextManager
from dfnetx_core.threat_engine.scoring.risk_modifier_engine import RiskModifierEngine
from dfnetx_core.threat_engine.profiles.profile_store import ProfileStore
from dfnetx_core.threat_engine.profiles.attacker_profile import AttackerProfile
from dfnetx_core.threat_engine.campaign_memory.campaign_tracker import CampaignTracker
from dfnetx_core.config.settings import get_settings


class DfNetXThreatEngine:
    def __init__(self, rules_dir: str = None, custom_rules_dir: str = None, schema_path: str = None):
        settings = get_settings()
        _engine_dir = os.path.dirname(os.path.abspath(__file__))

        from dfnetx_core.normalization.normalizer import EventNormalizer
        from dfnetx_core.enrichment.threat_intel import ThreatIntelEnricher
        from dfnetx_core.enrichment.mitre_mapper import MitreMapper
        from dfnetx_core.suppression.suppression_engine import SuppressionEngine
        from dfnetx_core.metrics.metrics_collector import get_metrics

        self.normalizer = EventNormalizer()
        self.ti_enricher = ThreatIntelEnricher()
        self.mitre_mapper = MitreMapper()
        self.suppression_engine = SuppressionEngine()
        self.metrics_engine = get_metrics()

        self.rules_dir = rules_dir or settings.rules_dir
        self.custom_rules_dir = custom_rules_dir or settings.custom_rules_dir
        self.schema_path = schema_path or os.path.join(_engine_dir, "schemas", "rdf_schema.json")

        self.loader = RDFLoader([self.rules_dir, self.custom_rules_dir], self.schema_path)
        self.registry = RDFRegistry()

        self.cache = RDFRuleCache()
        self.matcher = EventMatcher()

        self.threshold_engine = ThresholdEngine(self.cache)
        self.sequence_engine = SequenceEngine(self.cache)
        self.attack_chain_engine = AttackChainEngine()

        self.executor = RDFExecutor(
            threshold_engine=self.threshold_engine,
            sequence_engine=self.sequence_engine,
            attack_chain_engine=self.attack_chain_engine,
        )

        self.threat_context = ThreatContextManager()
        self.asset_context = AssetContextManager()
        self.risk_calculator = RiskCalculator(self.threat_context, self.asset_context)
        self.crisis_controller = CrisisModeController()
        self.behavioral_detector = BehavioralDetector(self.matcher)
        self.anomaly_detector = AnomalyDetector(self.matcher)
        self.story_gen = AttackStoryGenerator()
        self.timeline_builder = TimelineBuilder()
        self.action_builder = SOARActionBuilder()
        
        from dfnetx_core.response_engine.soar_engine import get_soar_engine
        self.soar_engine = get_soar_engine()
        self.dispatcher = ResponseDispatcher(response_engine=self.soar_engine)
        
        self.context_manager = ContextManager()
        self.risk_modifier_engine = RiskModifierEngine()
        self.profile_store = ProfileStore()
        self.campaign_tracker = CampaignTracker()
        self.reloader = RDFHotReloader(self.registry, self.loader, self.cache)

        self.reload_rules()

        # Rebuild threshold windows/cooldowns lost by the restart (disable with DFNETX_THRESHOLD_REPLAY=0)
        self.warm_start_summary = None
        if os.getenv("DFNETX_THRESHOLD_REPLAY", "1") != "0":
            self.warm_start_threshold_state()

    def reload_rules(self):
        rules = self.loader.load_all_rules()
        self.registry.update_rules(rules)
        self.cache.load_rules(rules)
        logger.info("[ThreatEngine] Loaded %d active rule definitions.", len(rules))
        if self.metrics_engine:
            self.metrics_engine.set_rules_loaded(len(rules))

    def warm_start_threshold_state(self, event_source=None):
        """Replay recently stored normalized events through the stateful rules (alerts muted)."""
        from dfnetx_core.threat_engine.correlation import warm_start
        try:
            if event_source is None:
                from dfnetx_core.storage.event_store import get_event_store
                event_source = get_event_store()
            summary = warm_start.replay_recent_events(
                self.executor,
                self.registry.get_all_rules(),
                event_source,
                max_events=int(os.getenv("DFNETX_THRESHOLD_REPLAY_MAX_EVENTS", warm_start.DEFAULT_MAX_EVENTS)),
                time_budget_seconds=float(os.getenv("DFNETX_THRESHOLD_REPLAY_BUDGET_SECONDS",
                                                    warm_start.DEFAULT_TIME_BUDGET_SECONDS)),
            )
        except Exception as e:  # never block boot on the warm start
            logger.warning("[ThreatEngine] Threshold warm start skipped: %s", e)
            return None
        self.warm_start_summary = summary
        logger.info("[ThreatEngine] Threshold warm start: %s", summary)
        return summary

    def set_crisis_mode(self, enabled: bool, scope=None):
        self.crisis_controller.set_crisis_mode(enabled, scope)
        logger.info("[ThreatEngine] Crisis Mode set to %s (Scope: %s)", enabled, scope)

    def process_scef_event(self, raw_event: dict) -> list:
        """Process a raw event by normalizing it first, then running through the full pipeline."""
        import time
        from dfnetx_core.normalization.validator import TelemetryValidator
        from dfnetx_core.storage.event_store import get_event_store

        start_total = time.perf_counter()
        db = get_event_store()

        if self.metrics_engine:
            self.metrics_engine.inc_events()

        # Extract connector identifier
        conn_val = raw_event.get("connector") or raw_event.get("source_type")
        if isinstance(conn_val, str) and conn_val:
            connector = conn_val
        elif "rule" in raw_event and isinstance(raw_event["rule"], dict):
            connector = "wazuh"
        elif "event_type" in raw_event and ("src_ip" in raw_event or "source" in raw_event or "http" in raw_event or "proto" in raw_event or "alert" in raw_event):
            connector = "suricata"
        else:
            connector = "generic"

        # Update collector health heartbeat
        if db:
            db.update_collector_health(
                connector=connector,
                status="connected",
                events_per_sec=1.0,  # default active rate
                dropped_count=0,
                queue_delay=0.0
            )

        event_id = raw_event.get("event_id") or raw_event.get("id") or raw_event.get("event_hash") or None

        # 1. Persist untouched Raw Event (First step of pipeline)
        if db:
            start_store = time.perf_counter()
            db.store_event(raw_event, source=connector)
            _record_profile_sample("raw_write", (time.perf_counter() - start_store) * 1000.0, event_id=event_id)

        # 2. Inbound schema validation
        is_valid, validation_errors = TelemetryValidator.validate_event(raw_event)
        if not is_valid:
            if db:
                db.store_invalid_event(validation_errors, connector, raw_event, "Validation check failed")
                db.store_audit_log("threat_engine", "validation_failed", "error", f"Rejected malformed event from {connector}: {validation_errors}")
            return []

        # 3. Canonical Normalization
        start_norm = time.perf_counter()
        normalized_event = self.normalizer.normalize(raw_event)
        _record_profile_sample("normalization", (time.perf_counter() - start_norm) * 1000.0, event_id=event_id)
        if self.metrics_engine:
            self.metrics_engine.inc_normalized()

        if isinstance(normalized_event, dict):
            scef_event = normalized_event.get("event", normalized_event)
        else:
            scef_event = normalized_event.dict_exclude_none()

        event_id = scef_event.get("event_id") or raw_event.get("event_id") or raw_event.get("id") or raw_event.get("event_hash")
        raw_event_id = raw_event.get("event_id") or raw_event.get("id") or raw_event.get("event_hash") or "unknown"
        queue_msg_id = raw_event.get("_msg_id") or raw_event.get("msg_id") or "unknown"
        retry_count = raw_event.get("_retry_count", 0)
        worker_id = raw_event.get("_worker_id") or "unknown"
        logger.info(
            "[ThreatEngineTrace] stage=normalize raw_event_id=%s canonical_event_id=%s queue_msg_id=%s worker_id=%s retry_count=%s timestamp=%s",
            raw_event_id,
            event_id,
            queue_msg_id,
            worker_id,
            retry_count,
            datetime.now(timezone.utc).isoformat(),
        )

        # 4. Store Normalized Event / Skip duplicates
        if db and event_id:
            start_norm_write = time.perf_counter()
            if db.has_normalized_event(event_id):
                logger.info("[ThreatEngineTrace] duplicate_skipped raw_event_id=%s canonical_event_id=%s", raw_event_id, event_id)
                db.store_audit_log(
                    module="threat_engine",
                    event="duplicate_event_skipped",
                    status="info",
                    message=f"Skipped duplicate event flow for {event_id}",
                    execution_time_ms=0.0,
                )
                _record_profile_sample("normalized_event_check", (time.perf_counter() - start_norm_write) * 1000.0, event_id=event_id)
                return []

            db.store_normalized_event(
                event_id=event_id,
                timestamp=scef_event.get("timestamp"),
                event_type=scef_event.get("event_type"),
                severity=scef_event.get("severity"),
                src_ip=scef_event.get("source", {}).get("ip"),
                dest_ip=scef_event.get("destination", {}).get("ip"),
                payload=scef_event
            )
            _record_profile_sample("normalized_event_write", (time.perf_counter() - start_norm_write) * 1000.0, event_id=event_id)

        # 5. Threat Intelligence Enrichment
        start_enrich = time.perf_counter()
        scef_event = self.ti_enricher.enrich_event(scef_event)
        _record_profile_sample("threat_intel", (time.perf_counter() - start_enrich) * 1000.0, event_id=event_id)

        if self.metrics_engine:
            self.metrics_engine.inc_enrichments()
        
        matched_alerts = []
        rules = self.registry.get_all_rules()

        signature_matched = False
        event_copy = self.crisis_controller.apply_overrides_to_event(scef_event)

        # 6. Rule Evaluation Pass
        for rule in rules:
            rule_id = rule.get("rule_id") or rule.get("metadata", {}).get("id")
            rule_name = rule.get("rule_name") or rule.get("metadata", {}).get("name") or "Unknown"

            start_rule = time.perf_counter()
            triggered, matched_events = self.executor.execute_rule(event_copy, rule)
            rule_latency = (time.perf_counter() - start_rule) * 1000.0
            _record_profile_sample("rule_evaluation", rule_latency, event_id=event_id, metadata={"rule_id": rule_id})

            # Log every rule evaluation to the Threat Detection Store
            if db:
                start_detection_write = time.perf_counter()
                db.store_threat_detection(
                    rule_id=str(rule_id),
                    rule_name=rule_name,
                    triggered=triggered,
                    matched_fields=[c.get("field") for c in rule.get("conditions", {}).get("all", []) + rule.get("conditions", {}).get("any", []) if c.get("field")],
                    matched_conditions=[c.get("operator") for c in rule.get("conditions", {}).get("all", []) + rule.get("conditions", {}).get("any", []) if c.get("operator")],
                    execution_time_ms=rule_latency,
                    reason="Matched rules conditions criteria" if triggered else "Conditions not met",
                    event_id=event_id
                )
                _record_profile_sample("detection_write", (time.perf_counter() - start_detection_write) * 1000.0, event_id=event_id, metadata={"rule_id": rule_id})

            if triggered:
                signature_matched = True
                start_alert_build = time.perf_counter()
                alert = self._build_alert(rule, event_copy, matched_events)
                _record_profile_sample("alert_build", (time.perf_counter() - start_alert_build) * 1000.0, event_id=event_id, metadata={"rule_id": rule_id})

                alert.setdefault("_trace", {})
                alert["_trace"].update({
                    "raw_event_id": raw_event_id,
                    "canonical_event_id": event_id,
                    "queue_msg_id": queue_msg_id,
                    "worker_id": worker_id,
                    "retry_count": retry_count,
                    "correlation_id": alert.get("correlation_id") or alert.get("incident_id") or None,
                    "prediction_id": alert.get("prediction_id") or None,
                })
                # Stateful rules: why the threshold fired (metric, window, group key)
                if matched_events and isinstance(matched_events[-1], dict) and matched_events[-1].get("_aggregation"):
                    alert["_trace"]["aggregation"] = matched_events[-1]["_aggregation"]

                # Check suppression
                is_suppressed, reason = self.suppression_engine.should_suppress(alert)
                if is_suppressed:
                    alert["_suppressed"] = True
                    alert["_suppression_reason"] = reason
                    if self.metrics_engine:
                        self.metrics_engine.inc_suppressed()
                else:
                    start_dispatch = time.perf_counter()
                    triggered_actions = self.dispatcher.dispatch_alert(alert, rule)
                    _record_profile_sample("dispatch", (time.perf_counter() - start_dispatch) * 1000.0, event_id=event_id, metadata={"rule_id": rule_id})
                    if self.metrics_engine:
                        self.metrics_engine.inc_alerts()

                matched_alerts.append(alert)

        # 7. Anomaly fallback rules pass
        if not signature_matched:
            behavioral_rules = self.cache.get_behavioral_rules()
            for r in behavioral_rules:
                val = self.behavioral_detector.evaluate_rule(event_copy, r)
                if val:
                    alert = self._build_alert(r, event_copy, [event_copy], is_anomaly=True)
                    is_suppressed, reason = self.suppression_engine.should_suppress(alert)
                    if is_suppressed:
                        alert["_suppressed"] = True
                        alert["_suppression_reason"] = reason
                    else:
                        self.dispatcher.dispatch_alert(alert, r)
                    matched_alerts.append(alert)
                    signature_matched = True
                    break

            if not signature_matched:
                anomaly_rule = self.anomaly_detector.detect_anomaly(event_copy)
                if anomaly_rule:
                    alert = self._build_alert(anomaly_rule, event_copy, [event_copy], is_anomaly=True)
                    is_suppressed, reason = self.suppression_engine.should_suppress(alert)
                    if is_suppressed:
                        alert["_suppressed"] = True
                        alert["_suppression_reason"] = reason
                    else:
                        self.dispatcher.dispatch_alert(alert, anomaly_rule)
                    matched_alerts.append(alert)

        # Log pipeline audit summary
        latency_total = (time.perf_counter() - start_total) * 1000.0
        _record_profile_sample("pipeline_total", latency_total, event_id=event_id)
        if db:
            db.store_audit_log(
                module="threat_engine",
                event="event_processed",
                status="success",
                message=f"Event {event_id} processed through threat pipeline. Matched alerts: {len(matched_alerts)}",
                execution_time_ms=latency_total
            )

        return matched_alerts

    def _build_alert(self, rule: dict, trigger_event: dict, triggering_events: list, is_anomaly: bool = False) -> dict:
        rule_id = rule.get("rule_id") or rule.get("metadata", {}).get("id") or str(uuid.uuid4())
        rule_name = rule.get("rule_name") or rule.get("metadata", {}).get("name") or "Unknown Event Anomaly"

        dest_ip = (
            trigger_event.get("destination", {}).get("ip")
            or trigger_event.get("dest_ip")
            or trigger_event.get("destination_ip")
        )
        src_ip = (
            trigger_event.get("source", {}).get("ip")
            or trigger_event.get("src_ip")
            or trigger_event.get("source_ip")
        )
        hostname = (
            trigger_event.get("destination", {}).get("hostname")
            or trigger_event.get("destination", {}).get("ip")
            or trigger_event.get("source", {}).get("hostname")
            or trigger_event.get("source", {}).get("ip")
            or trigger_event.get("host", {}).get("hostname")
            or trigger_event.get("host", {}).get("ip")
            or trigger_event.get("hostname")
            or dest_ip
            or src_ip
            or "Unknown"
        )
        username = (
            (trigger_event.get("user") if isinstance(trigger_event.get("user"), str) else None)
            or (trigger_event.get("user", {}).get("name") if isinstance(trigger_event.get("user"), dict) else None)
            or trigger_event.get("username")
            or trigger_event.get("user", {}).get("id")
            or "N/A"
        )

        process_name = (
            trigger_event.get("process", {}).get("name")
            or trigger_event.get("process_name")
            or trigger_event.get("process")
            or trigger_event.get("process", {}).get("command_line")
        )

        # Get ML engine and predict
        ml_risk = None
        ml_conf = None
        ml_explain = {}
        num_historical_samples = 0
        try:
            from dfnetx_core.ml_engine.engine import get_ml_engine
            from dfnetx_core.normalization.schema import CanonicalEvent
            from dfnetx_core.ml_engine.explainability import ExplainabilityEngine
            import numpy as np

            ml_engine = get_ml_engine()
            
            # Map trigger_event dict to CanonicalEvent schema
            event_obj = CanonicalEvent(
                event_id=f"evt-{int(time.time() * 1000)}",
                timestamp=trigger_event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                event_type=rule_name,
                severity=rule.get("severity", "medium"),
                source={"ip": src_ip},
                destination={"ip": dest_ip},
                raw_event=trigger_event
            )
            history = ml_engine.feature_store.get_entity_features(src_ip or "unknown")
            num_historical_samples = history.get("historical_alert_count", 0)
            
            # Predict
            start_infer = time.perf_counter()
            ml_res = ml_engine.inference_engine.predict_event(event_obj, history)
            latency_ms = (time.perf_counter() - start_infer) * 1000.0
            
            ml_risk = ml_res.get("risk_score")
            ml_conf = ml_res.get("confidence")
            
            # Run explainability
            state = ml_engine.manager.get_active_model()
            if state:
                classifier = state.get("threat_classifier")
                weights = classifier.weights if classifier else np.zeros((1, 118))
                feature_names = ml_engine.inference_engine.pipeline.feature_names
                x_vec = np.array(ml_res.get("x_vec", [0.0]*118), dtype=np.float32)
                
                # Check target index
                predicted_class = ml_res.get("threat_category", "unknown")
                class_idx = classifier.class_to_idx.get(predicted_class, 0) if classifier else 0
                class_weights = weights[class_idx] if class_idx < len(weights) else weights[0]
                
                ml_explain = ExplainabilityEngine.generate_full_explanation(
                    x_vec=x_vec,
                    weights=class_weights,
                    feature_names=feature_names,
                    model_version=ml_engine.manager.get_active_version() or "v1.0.0",
                    latency_ms=latency_ms,
                    predicted_class=predicted_class,
                    probability=ml_res.get("confidence", 0.5),
                    confidence=ml_res.get("confidence", 0.5)
                )
                ml_explain["inference_timestamp"] = datetime.now(timezone.utc).isoformat()
        except Exception as e:
            logger.error(f"[ThreatEngine] ML inference failed in pre-alert pipeline: {e}")

        crisis_state = self.crisis_controller.get_state()
        context = self.asset_context.build_context(trigger_event, crisis_state)
        prog_score = self.attack_chain_engine.get_progression_score(triggering_events)
        base_risk, confidence_score, severity = self.risk_calculator.calculate_risk(
            rule, context, trigger_event, prog_score,
            ml_risk=ml_risk, ml_conf=ml_conf,
            num_historical_samples=num_historical_samples
        )

        mitre_stage = "Discovery"
        metadata = rule.get("metadata", {})
        mitre_data = rule.get("mitre_mapping") or metadata.get("mitre_mapping") or metadata.get("mitre_attack") or rule.get("mitre_attack") or []
        
        mitre_enrichments = []
        if mitre_data and isinstance(mitre_data, list):
            for idx, item in enumerate(mitre_data):
                if isinstance(item, dict):
                    if idx == 0:
                        mitre_stage = item.get("tactic", "Discovery")
                    technique_id = item.get("technique_id") or item.get("technique")
                    if technique_id:
                        enriched = self.mitre_mapper.enrich(technique_id)
                        mitre_enrichments.append({"id": technique_id, **enriched})
                else:
                    tech_str = str(item)
                    if idx == 0:
                        mitre_stage = tech_str
                    enriched = self.mitre_mapper.enrich(tech_str)
                    mitre_enrichments.append({"id": tech_str, **enriched})

        category_name = metadata.get("threat_category") or rule.get("threat_category") or mitre_stage
        attacker_context = self.context_manager.update_context(src_ip, category_name, base_risk)

        active_camp = self.campaign_tracker.update_campaign(src_ip, mitre_stage, base_risk)
        is_campaign_active = active_camp["current_stage"] != "Unknown"

        risk_score = self.risk_modifier_engine.apply_modifiers(
            base_score=base_risk,
            context=attacker_context,
            event_timestamp=trigger_event.get("timestamp"),
            is_campaign=is_campaign_active,
        )

        if risk_score <= 25:
            severity = "informational"
        elif risk_score <= 45:
            severity = "low"
        elif risk_score <= 65:
            severity = "medium"
        elif risk_score <= 85:
            severity = "high"
        else:
            severity = "critical"

        profile = self.profile_store.get_profile(src_ip)
        if not profile:
            profile = AttackerProfile(src_ip=src_ip, first_seen=attacker_context.first_seen)
        profile.total_alerts = attacker_context.alert_count
        profile.last_seen = attacker_context.last_seen
        profile.highest_risk = max(profile.highest_risk, risk_score)

        camp_id = active_camp.get("campaign_id")
        if camp_id and camp_id not in profile.campaigns:
            profile.campaigns.append(camp_id)
            attacker_context.campaign_count = len(profile.campaigns)
            self.context_manager.store.save_context(attacker_context)
        self.profile_store.save_profile(profile)

        timeline = (
            self.timeline_builder.build_timeline(triggering_events)
            if len(triggering_events) > 1
            else [f"{trigger_event.get('timestamp')}: Event matched {rule_name}"]
        )
        story = self.story_gen.build_narrative(rule, triggering_events, risk_score, timeline)
        recommendations = (
            rule.get("recommended_actions")
            or rule.get("explanation", {}).get("recommended_actions")
            or [{"step": 1, "action": "Investigate source event logs for further indications of compromise."}]
        )

        source_type_val = trigger_event.get("source_type") or trigger_event.get("connector") or "generic"
        origin_val = trigger_event.get("origin") or trigger_event.get("generic_origin") or (trigger_event.get("raw_event", {}).get("origin") if isinstance(trigger_event.get("raw_event"), dict) else "system_log")

        return {
            "alert_id":         f"alert-{int(time.time() * 1000)}",
            "timestamp":        datetime.now(timezone.utc).isoformat(),
            "rule_id":          rule_id,
            "rule_name":        rule_name,
            "severity":         severity,
            "risk_score":       risk_score,
            "confidence_score": confidence_score,
            "affected_host":    hostname,
            "user":             username,
            "source_ip":        src_ip or "unknown",
            "source_type":      source_type_val,
            "origin":           origin_val,
            "generic_origin":   origin_val,
            "attack_story":     story,
            "recommendations":  recommendations,
            "mitre_enrichment": mitre_enrichments,
            "explainability":   ml_explain,
            "ml_predictions":   {
                "threat_category": ml_explain.get("prediction", {}).get("predicted_class", "unknown"),
                "risk_score":      float(risk_score),
                "confidence":      float(confidence_score) / 100.0,
                "mitre_mapping":   mitre_enrichments,
                "predicted_next_stage": "Unknown",
                "prediction_reason": ml_explain.get("analyst_explanation", {}).get("summary", "")
            },
            "threat_category": category_name,
            "process_name": process_name
        }

    def get_status(self) -> dict:
        return {
            "status": "healthy",
            "rules_loaded": len(self.registry.get_all_rules()),
            "crisis_mode": self.crisis_controller.get_state().get("active", False),
            "uptime_seconds": 0.0,
        }
