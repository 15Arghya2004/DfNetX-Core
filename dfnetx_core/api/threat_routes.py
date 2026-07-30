from fastapi import APIRouter, Depends, Request, HTTPException
from pydantic import BaseModel, Field, validator
from typing import List, Dict, Any, Optional
from dfnetx_core.security.auth import require_soc_analyst
from dfnetx_core.storage.event_store import get_event_store
from dfnetx_core.normalization.validator import TelemetryValidator

router = APIRouter(tags=["Threat"])

class EventPayload(BaseModel):
    event: Dict[str, Any] = Field(
        ...,
        description=(
            "Raw security event payload. Supports Suricata EVE JSON, Wazuh JSON, "
            "and generic normalized log telemetry. Must include 'timestamp' and "
            "at least one of: 'event_type', 'type', or a 'rule' dict."
        )
    )

    @validator("event")
    def event_non_empty(cls, v):
        if not v:
            raise ValueError("Event payload cannot be empty")
        return v

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Suricata IDS Alert",
                    "description": "A network intrusion alert from the Suricata IDS engine.",
                    "value": {
                        "event": {
                            "timestamp": "2026-07-27T12:00:00.000Z",
                            "event_type": "alert",
                            "src_ip": "192.168.1.100",
                            "src_port": 54321,
                            "dest_ip": "10.0.0.5",
                            "dest_port": 443,
                            "proto": "TCP",
                            "severity": "critical",
                            "source_type": "suricata",
                            "alert": {
                                "signature": "ET MALWARE Meterpreter Reverse Shell",
                                "signature_id": 2019284,
                                "category": "A Network Trojan was Detected",
                                "severity": 1
                            }
                        }
                    }
                },
                {
                    "summary": "Wazuh Host Alert",
                    "description": "A host-based intrusion detection alert from the Wazuh HIDS agent.",
                    "value": {
                        "event": {
                            "timestamp": "2026-07-27T12:05:00.000Z",
                            "event_type": "alert",
                            "severity": "high",
                            "source_type": "wazuh",
                            "agent": {
                                "id": "001",
                                "name": "web-server-prod",
                                "ip": "10.0.0.5"
                            },
                            "rule": {
                                "id": "5501",
                                "level": 10,
                                "description": "Rootcheck: System Audit - Process hiding via bind mount",
                                "mitre": {
                                    "id": ["T1014"],
                                    "tactic": ["Defense Evasion"],
                                    "technique": ["Rootkit"]
                                }
                            },
                            "data": {
                                "srcip": "192.168.1.100",
                                "dstip": "10.0.0.5"
                            }
                        }
                    }
                }
            ]
        }
    }

class ThreatIngestResponse(BaseModel):
    status: str = Field(..., description="Ingestion status (e.g. queued)")
    message: str = Field(..., description="Message details")

class ThreatStatusResponse(BaseModel):
    status: str = Field(..., description="Threat engine status")
    rules_loaded: int = Field(..., description="Total rule pack rules loaded")
    crisis_mode: bool = Field(default=False, description="Whether the engine is in crisis mode")
    uptime_seconds: float = Field(default=0.0, description="Threat engine uptime in seconds")

@router.post("/events/ingest", response_model=ThreatIngestResponse, summary="Ingest raw event")
async def ingest_event(request: Request, payload: EventPayload):
    threat_engine = getattr(request.app.state.engines, "threat", None)
    if not threat_engine:
        raise HTTPException(status_code=503, detail="Threat engine offline")

    raw_event = payload.event
    import logging

    logging.getLogger("dfnetx.threat_routes").debug(
        "Incoming event keys: %s",
        list(raw_event.keys())
    )

    # Validate raw event before anything else!
    if not isinstance(raw_event, dict) or not raw_event:
        raise HTTPException(status_code=422, detail="Event payload cannot be empty")

    timestamp = raw_event.get("timestamp") or raw_event.get("ts") or raw_event.get("@timestamp")
    has_event_type = raw_event.get("event_type") or raw_event.get("type") or ("rule" in raw_event and isinstance(raw_event["rule"], dict))

    if not timestamp:
        raise HTTPException(status_code=422, detail="Validation failed: Missing mandatory 'timestamp' field.")
    if not has_event_type:
        raise HTTPException(status_code=422, detail="Validation failed: Missing mandatory 'event_type' field.")

    # ── Detect source type from raw event ──────────────────────────────────────
    from dfnetx_core.normalization.normalizer import EventNormalizer

    normalizer = EventNormalizer()
    source_type = normalizer.detect_source(raw_event)

    logging.getLogger("dfnetx.threat_routes").debug(
        "Detected source: %s",
        source_type
    )

    # ── Persist raw event immediately ─────────────────────────────────────────
    raw_event["source_type"] = source_type
    raw_event["connector"] = source_type
    try:
        event_store = get_event_store()
        event_store.store_event(raw_event, source=source_type)
    except Exception as store_err:
        import logging
        logging.getLogger("dfnetx.threat_routes").warning(
            "EventStore write error: %s", store_err
        )

    # ── Publish to Event Bus ──────────────────────────────────────────────────
    from dfnetx_core.event_bus.bus import EventPublisher
    pub = EventPublisher()
    pub.publish("events.ingested", raw_event)

    return {"status": "queued", "message": "Event published to internal bus"}

@router.get("/status", response_model=ThreatStatusResponse, summary="Get threat engine status")
async def get_threat_status(request: Request):
    threat_engine = getattr(request.app.state.engines, "threat", None)
    if not threat_engine:
        raise HTTPException(status_code=503, detail="Threat engine offline")
    return threat_engine.get_status()


