"""
dfnetx_core/event_bus/subscribers.py

Wires up all the pub/sub event handlers.
Engines do not call each other directly; they react to events on the bus.
"""
import logging
from dfnetx_core.event_bus.bus import EventSubscriber, EventPublisher

logger = logging.getLogger("dfnetx.subscribers")


def init_subscribers(engines):
    sub_raw = EventSubscriber()
    sub_alerts = EventSubscriber()
    sub_incidents = EventSubscriber()

    # ── 1. Raw Events Ingested ──────────────────────────────────────
    def handle_raw_event(msg):
        from dfnetx_core.event_bus.queue import get_event_queue
        try:
            get_event_queue().push(msg)
        except Exception as e:
            logger.error("[Subscribers] Failed to push raw event to queue: %s", e)

    sub_raw.subscribe("events.ingested", handle_raw_event)

    # ── 2. Alerts Generated ──────────────────────────────────────────
    def handle_alert(msg):
        alert = msg.get("alert")
        source_type = msg.get("source_type")

        if engines.correlation:
            engines.correlation.ingest_alert(
                alert,
                source_type=source_type
            )

        if engines.prediction:
            engines.prediction.analyze_alert(alert)

        if (
            engines.investigation
            and alert.get("severity") in ["high", "critical"]
        ):
            engines.investigation.trigger_investigation(
                source_ip=alert.get("source_ip"),
                incident_id=None,
                severity=alert.get("severity")
            )

        if engines.event_store:
            engines.event_store.store_timeline_event(
                event_type="alert",
                ref_id=alert.get("alert_id", "unknown"),
                description=f"Generated alert: {alert.get('rule_name', 'Unknown')}",
                source_ip=alert.get("source_ip"),
                severity=alert.get("severity", "medium")
            )

    sub_alerts.subscribe("alerts.generated", handle_alert)

    # ── 3. Incidents Correlated ──────────────────────────────────────
    def handle_incident(msg):
        incident = msg.get("incident")

        try:
            from dfnetx_core.ml_engine.engine import get_ml_engine
            ml_engine = get_ml_engine()
            incident = ml_engine.process_incident(incident)
        except Exception as e:
            logger.error(f"[ML Engine] Failed to process incident: {e}")

        if engines.prediction:
            engines.prediction.analyze_incident(incident)

        if engines.event_store:
            engines.event_store.store_incident(incident)

        pub = EventPublisher()
        pub.publish(
            "soar.trigger",
            {
                "incident": incident
            }
        )

    sub_incidents.subscribe("incidents.correlated", handle_incident)

    logger.info("[EventBus] Subscribers initialized.")

    # Prevent garbage collection
    engines.subscribers = [
        sub_raw,
        sub_alerts,
        sub_incidents,
    ]