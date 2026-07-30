"""
dfnetx_core/api/dashboard_routes.py

Dashboard REST API for DfNetX V10.

Provides all endpoints consumed by the live dashboard.
All routes are read-only and pull from the persistent EventStore (SQLite).
No memory queries from engines anymore.
"""
from fastapi import APIRouter, Request, HTTPException, Query
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
import logging
import json

from dfnetx_core.storage.event_store import get_event_store

logger = logging.getLogger("dfnetx.dashboard_api")

router = APIRouter(tags=["Dashboard"])


def _event_store():
    try:
        return get_event_store()
    except Exception as e:
        logger.error("[DashboardAPI] EventStore unavailable: %s", e)
        raise HTTPException(status_code=503, detail="Event store not available")


# ── Response Models ──────────────────────────────────────────────────────────

class EventResponseModel(BaseModel):
    event_id: str = Field(..., description="Unique event identifier")
    timestamp: str = Field(..., description="ISO timestamp of the event")
    event_type: str = Field(..., description="Type of security event")
    severity: str = Field(..., description="Severity level")
    src_ip: str = Field(..., description="Source IP address")
    dest_ip: str = Field(..., description="Destination IP address")
    payload: Dict[str, Any] = Field(..., description="Raw event payload")

class EventsListResponse(BaseModel):
    total: int = Field(..., description="Total count of matching events")
    limit: int = Field(..., description="Query limit parameter")
    offset: int = Field(..., description="Query offset parameter")
    events: List[EventResponseModel] = Field(..., description="List of events")

class AlertResponseModel(BaseModel):
    alert_id:     str             = Field(..., description="Unique alert ID")
    rule_name:    str             = Field(..., description="Name of the detection rule that triggered this alert")
    severity:     str             = Field(..., description="Severity level (critical | high | medium | low)")
    risk_score:   float           = Field(..., description="Calculated risk score (0–100)")
    source_ip:    str             = Field(..., description="Attacking source IP address")
    affected_host:str             = Field(..., description="Target hostname or IP address")
    source_type:  str             = Field(..., description="Log source type (suricata | wazuh | generic)")
    mitre_data:   List[Dict[str, Any]] = Field(default=[], description="Observed MITRE ATT&CK techniques")
    created_at:   str             = Field(..., description="Alert generation time (ISO 8601)")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Critical Suricata alert",
                    "value": {
                        "alert_id":      "alert-1785141759001",
                        "rule_name":     "ET MALWARE Meterpreter Reverse Shell",
                        "severity":      "critical",
                        "risk_score":    95.0,
                        "source_ip":     "192.168.1.100",
                        "affected_host": "10.0.0.5",
                        "source_type":   "suricata",
                        "mitre_data":    [{"technique_id": "T1059", "name": "Command and Scripting Interpreter"}],
                        "created_at":    "2026-07-27T12:00:00Z"
                    }
                }
            ]
        }
    }

class AlertsListResponse(BaseModel):
    total:  int                  = Field(..., description="Total count of matching alerts")
    limit:  int                  = Field(..., description="Query limit parameter")
    offset: int                  = Field(..., description="Query offset parameter")
    alerts: List[AlertResponseModel] = Field(..., description="List of alerts")

class IncidentResponseModel(BaseModel):
    incident_id:   str        = Field(..., description="Unique correlated incident identifier")
    correlated_at: str        = Field(..., description="Timestamp when sources were correlated (ISO 8601)")
    source_ip:     str        = Field(..., description="Primary attacking source IP address")
    severity:      str        = Field(..., description="Incident severity level (critical | high | medium | low)")
    sources:       List[str]  = Field(..., description="List of log source types that contributed to this incident")
    alert_count:   int        = Field(..., description="Total number of alerts grouped into this incident")
    risk_score:    float      = Field(..., description="Maximum risk score across constituent alerts (0–100)")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Multi-source correlated incident",
                    "value": {
                        "incident_id":   "inc-192.168.1.100-1785082250",
                        "correlated_at": "2026-07-27T12:00:00Z",
                        "source_ip":     "192.168.1.100",
                        "severity":      "critical",
                        "sources":       ["suricata", "wazuh"],
                        "alert_count":   14,
                        "risk_score":    97.5
                    }
                }
            ]
        }
    }

class IncidentsListResponse(BaseModel):
    total:     int                         = Field(..., description="Total count of correlated incidents")
    incidents: List[IncidentResponseModel] = Field(..., description="List of correlated incidents")

class PredictionResponseModel(BaseModel):
    source_ip:       str           = Field(..., description="Attacker source IP under forecast")
    predicted_stage: str           = Field(..., description="Most probable next kill-chain stage")
    probability:     int           = Field(..., description="Transition probability (0–100)")
    current_stage:   str           = Field(..., description="Currently observed kill-chain stage")
    campaign:        Optional[str] = Field(None, description="Associated campaign identifier, if identified")
    risk:            float         = Field(..., description="Normalized confidence score (0.0–1.0)")
    time:            str           = Field(..., description="Forecast generation timestamp (ISO 8601)")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Active lateral movement prediction",
                    "value": {
                        "source_ip":       "192.168.1.100",
                        "predicted_stage": "Initial Access",
                        "probability":     72,
                        "current_stage":   "Reconnaissance",
                        "campaign":        None,
                        "risk":            0.85,
                        "time":            "2026-07-27T12:10:00Z"
                    }
                }
            ]
        }
    }

class PredictionsListResponse(BaseModel):
    total:          int                           = Field(..., description="Total count of active forecasts")
    live_forecasts: List[PredictionResponseModel] = Field(..., description="List of live attack-stage forecasts")

class InvestigationResponseModel(BaseModel):
    incident_id:      str = Field(..., description="Unique incident identifier")
    created_at:       str = Field(..., description="Report generation timestamp (ISO 8601)")
    source_ip:        str = Field(..., description="Attacker IP under investigation")
    severity:         str = Field(..., description="Incident severity level (critical | high | medium | low)")
    status:           str = Field(..., description="Case status (open | in_progress | closed)")
    assigned_analyst: str = Field(..., description="SOC analyst assigned to this case")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Open investigation — lateral movement",
                    "value": {
                        "incident_id":      "inc-192.168.1.100-1785082250",
                        "created_at":       "2026-07-27T12:00:00Z",
                        "source_ip":        "192.168.1.100",
                        "severity":         "critical",
                        "status":           "in_progress",
                        "assigned_analyst": "analyst-01"
                    }
                }
            ]
        }
    }

class InvestigationsListResponse(BaseModel):
    total:          int                               = Field(..., description="Total count of investigations")
    investigations: List[InvestigationResponseModel]  = Field(..., description="List of automated investigation reports")

class TimelineResponseModel(BaseModel):
    kind:      str = Field(..., description="Entry type: 'alert' (detection) or 'event' (raw telemetry)")
    ts:        str = Field(..., description="Event timestamp (ISO 8601)")
    label:     str = Field(..., description="Human-readable description of the event")
    source_ip: str = Field(..., description="Source IP associated with this event")
    severity:  str = Field(..., description="Severity classification (critical | high | medium | low | informational)")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Timeline alert entry",
                    "value": {
                        "kind":      "alert",
                        "ts":        "2026-07-27T12:05:00Z",
                        "label":     "ET MALWARE Meterpreter Reverse Shell",
                        "source_ip": "192.168.1.100",
                        "severity":  "critical"
                    }
                }
            ]
        }
    }

class TimelineListResponse(BaseModel):
    total:    int                        = Field(..., description="Total count of timeline entries")
    timeline: List[TimelineResponseModel] = Field(..., description="Chronological list of events and alerts")

class MetricsResponseModel(BaseModel):
    total_events:     int   = Field(..., description="Total security events ingested across all sources")
    total_alerts:     int   = Field(..., description="Total alerts generated by the detection engine")
    critical_alerts:  int   = Field(..., description="Number of alerts classified as critical severity")
    high_alerts:      int   = Field(..., description="Number of alerts classified as high severity")
    unique_attackers: int   = Field(..., description="Number of distinct attacking IP addresses observed")
    avg_risk_score:   float = Field(..., description="Mean risk score across all active alerts (0–100)")
    suricata_events:  int   = Field(..., description="Events ingested from the Suricata IDS collector")
    wazuh_events:     int   = Field(..., description="Events ingested from the Wazuh HIDS collector")
    severity_breakdown: Dict[str, int] = Field(default_factory=dict, description="Breakdown of alerts by severity")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Live platform metrics snapshot",
                    "value": {
                        "total_events":     15234,
                        "total_alerts":     263,
                        "critical_alerts":  12,
                        "high_alerts":      47,
                        "unique_attackers": 5,
                        "avg_risk_score":   68.4,
                        "suricata_events":  9801,
                        "wazuh_events":     5433
                    }
                }
            ]
        }
    }

class IOCResponseModel(BaseModel):
    id: int = Field(..., description="Database ID")
    ioc_type: str = Field(..., description="IOC Type (e.g. ip, domain)")
    value: str = Field(..., description="IOC Value")
    source_ip: str = Field(..., description="Source IP associated with the IOC")
    created_at: str = Field(..., description="Extraction timestamp")

class IOCListResponse(BaseModel):
    total: int = Field(..., description="Total count of matching IOCs")
    iocs: List[IOCResponseModel] = Field(..., description="List of IOCs")

class MitreResponseModel(BaseModel):
    technique_id: str = Field(..., description="MITRE Technique ID")
    name: str = Field(..., description="Technique Name")
    tactic: str = Field(..., description="MITRE Tactic")
    count: int = Field(..., description="Number of occurrences")

class MitreListResponse(BaseModel):
    total: int = Field(..., description="Total count of MITRE techniques")
    techniques: List[MitreResponseModel] = Field(..., description="List of MITRE techniques")

class AttackerResponseModel(BaseModel):
    source_ip:   str   = Field(..., description="Attacker IP address")
    alert_count: int   = Field(..., description="Total alerts generated by this IP")
    max_risk:    float = Field(..., description="Highest risk score observed from this attacker (0–100)")
    last_seen:   Optional[str] = Field(None, description="Timestamp of the most recent alert from this IP (ISO 8601)")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Top attacker entry",
                    "value": {
                        "source_ip":   "192.168.1.100",
                        "alert_count": 47,
                        "max_risk":    97.5,
                        "last_seen":   "2026-07-27T12:00:00Z"
                    }
                }
            ]
        }
    }

class AttackersListResponse(BaseModel):
    total:     int                         = Field(..., description="Total count of tracked attackers")
    attackers: List[AttackerResponseModel] = Field(..., description="Ranked list of top attacking IPs")

class TargetResponseModel(BaseModel):
    affected_host: str = Field(..., description="Target hostname or IP")
    alert_count: int = Field(..., description="Number of alerts targeting this host")
    max_risk: float = Field(..., description="Highest risk score associated with this host")

class TargetsListResponse(BaseModel):
    total: int = Field(..., description="Total count of targets")
    targets: List[TargetResponseModel] = Field(..., description="List of top targets")

class AssetResponseModel(BaseModel):
    asset_id: str = Field(..., description="Unique asset ID")
    name: str = Field(..., description="Asset name")
    ip_address: str = Field(..., description="IP address of the asset")
    criticality: str = Field(..., description="Criticality rating (e.g. high, medium, low)")
    owner: str = Field(..., description="Asset owner")

class AssetsListResponse(BaseModel):
    total: int = Field(..., description="Total count of assets")
    assets: List[AssetResponseModel] = Field(..., description="List of assets")

class UserResponseModel(BaseModel):
    username: str = Field(..., description="Unique username")
    role: str = Field(..., description="User role")
    email: str = Field(..., description="User email address")
    last_login: str = Field(..., description="Timestamp of last login")

class UsersListResponse(BaseModel):
    total: int = Field(..., description="Total count of users")
    users: List[UserResponseModel] = Field(..., description="List of users")

class StatusResponseModel(BaseModel):
    status: str = Field(..., description="Status (e.g. online, degraded)")
    total_events: int = Field(..., description="Total events count")
    total_alerts: int = Field(..., description="Total alerts count")
    critical_alerts: int = Field(..., description="Critical alerts count")
    high_alerts: int = Field(..., description="High alerts count")
    unique_attackers: int = Field(..., description="Unique attackers count")
    avg_risk_score: float = Field(..., description="Average risk score")


# ── Cleaning and Suppressing Helpers ─────────────────────────────────────────

def clean_value(v: Any, default: Any = "—") -> Any:
    if v is None:
        return default
    if isinstance(v, str):
        val = v.strip()
        if val.lower() in ("unknown", "null", "none", "0.0.0.0", "", "undefined"):
            return default
        return v
    return v

def clean_mitre_mapping(mitre_list: Any) -> list:
    if not mitre_list:
        return []
    if isinstance(mitre_list, str):
        try:
            mitre_list = json.loads(mitre_list)
        except Exception:
            return []
    if not isinstance(mitre_list, list):
        return []
    cleaned = []
    for m in mitre_list:
        if not isinstance(m, dict):
            continue
        m_id = m.get("id") or m.get("technique_id")
        name = m.get("name")
        tactic = m.get("tactic")
        if not m_id or m_id.lower() in ("unknown", "null", "none", "", "n/a"):
            continue
        if name in ("Unknown", "unknown", "N/A", "") and tactic in ("Unknown", "unknown", "N/A", ""):
            continue
        cleaned.append({
            "technique_id": m_id,
            "name": clean_value(name, "Security Technique"),
            "tactic": clean_value(tactic, "Initial Access"),
            "description": clean_value(m.get("description"), "No description available.")
        })
    return cleaned


def _normalize_ts(ts: str) -> str:
    """Normalize SQLite 'YYYY-MM-DD HH:MM:SS' to ISO 8601 'YYYY-MM-DDTHH:MM:SSZ'.
    Leaves already-ISO strings unchanged."""
    if not ts:
        return ""
    if "T" in ts:
        return ts if ts.endswith("Z") else ts + "Z"
    # SQLite format: "2026-07-26 16:10:50"
    return ts.replace(" ", "T", 1) + "Z"


# ── Route Implementations ────────────────────────────────────────────────────

@router.get(
    "/events",
    response_model=EventsListResponse,
    summary="List raw security events",
    description=(
        "Returns raw security events ingested from all collectors (Suricata, Wazuh, generic). "
        "Events are the lowest-level telemetry record. "
        "Filter by source type, event type, or source IP. Supports pagination."
    )
)
async def get_events(
    limit:      int           = Query(100, ge=1, le=1000, description="Maximum records to return"),
    offset:     int           = Query(0,   ge=0,          description="Pagination offset"),
    source:     Optional[str] = Query(None, description="Filter by source type: suricata | wazuh"),
    event_type: Optional[str] = Query(None, description="Filter by event type (e.g. alert, dns, http)"),
    src_ip:     Optional[str] = Query(None, description="Filter by source IP address"),
):
    store = _event_store()
    raw_events = store.get_events(limit=limit * 2, offset=offset, source=source, event_type=event_type, src_ip=src_ip)
    cleaned_events = []
    for ev in raw_events:
        ev_id = ev.get("event_id") or ev.get("id")
        ts = ev.get("timestamp") or ev.get("created_at")
        if not ev_id or not ts:
            continue
        cleaned_events.append({
            "event_id": str(ev_id),
            "timestamp": clean_value(ts, "2026-07-27T00:00:00Z"),
            "event_type": clean_value(ev.get("event_type"), "generic"),
            "severity": clean_value(ev.get("severity"), "informational"),
            "src_ip": clean_value(ev.get("src_ip"), "—"),
            "dest_ip": clean_value(ev.get("dest_ip"), "—"),
            "payload": ev.get("payload") or {}
        })
    return {
        "total": len(cleaned_events),
        "limit": limit,
        "offset": offset,
        "events": cleaned_events[:limit]
    }


@router.get(
    "/alerts",
    response_model=AlertsListResponse,
    summary="List analyst-facing security alerts",
    description=(
        "Returns normalized, analyst-facing alerts generated by the DfNetX detection engine. "
        "Internal fields (DB id, raw payload, rule_id) are suppressed. "
        "Timestamps are ISO 8601. MITRE techniques include technique_id and name only. "
        "Supports pagination and filtering by severity or source type."
    )
)
async def get_alerts(
    limit:       int           = Query(100, ge=1, le=1000, description="Maximum alerts to return"),
    offset:      int           = Query(0,   ge=0,          description="Pagination offset"),
    severity:    Optional[str] = Query(None, description="Filter by severity: critical | high | medium | low"),
    source_type: Optional[str] = Query(None, description="Filter by source: suricata | wazuh | generic"),
):
    store = _event_store()
    raw_alerts = store.get_alerts(limit=limit * 2, offset=offset, severity=severity, source_type=source_type)
    cleaned_alerts = []
    for a in raw_alerts:
        a_id = a.get("alert_id")
        rule_name = a.get("rule_name")
        created_at = a.get("created_at")
        if not a_id or not rule_name or not created_at:
            continue
        if "dummy" in str(rule_name).lower() or "placeholder" in str(rule_name).lower():
            continue
        
        # Only keep technique_id and name for list view (no internal description)
        raw_mitre = clean_mitre_mapping(a.get("mitre_data"))
        mitre = [{"technique_id": m["technique_id"], "name": m.get("name", "—")} for m in raw_mitre]

        cleaned_alerts.append({
            "alert_id":     a_id,
            "rule_name":    rule_name,
            "severity":     clean_value(a.get("severity"), "medium"),
            "risk_score":   float(a.get("risk_score") or 0.0),
            "source_ip":    clean_value(a.get("source_ip"), "—"),
            "affected_host":clean_value(a.get("affected_host"), "—"),
            "source_type":  clean_value(a.get("source_type"), "generic"),
            "mitre_data":   mitre,
            "created_at":   _normalize_ts(created_at),
        })
    return {"total": len(cleaned_alerts), "limit": limit, "offset": offset, "alerts": cleaned_alerts[:limit]}


@router.get(
    "/threat-feed",
    response_model=AlertsListResponse,
    summary="Live threat intelligence feed",
    description=(
        "Provides a live threat feed of alerts ordered by most recent. "
        "Equivalent to /alerts but semantically represents the active threat surface. "
        "Used by the dashboard threat-feed panel."
    )
)
async def get_threat_feed(
    limit:       int           = Query(100, ge=1, le=1000, description="Maximum alerts to return"),
    offset:      int           = Query(0,   ge=0,          description="Pagination offset"),
    severity:    Optional[str] = Query(None, description="Filter by severity: critical | high | medium | low"),
    source_type: Optional[str] = Query(None, description="Filter by source: suricata | wazuh | generic"),
):
    return await get_alerts(limit=limit, offset=offset, severity=severity, source_type=source_type)


@router.get(
    "/incidents",
    response_model=IncidentsListResponse,
    summary="List correlated incidents",
    description=(
        "Returns correlated incidents produced by the Correlation Engine. "
        "Each incident groups multiple alerts from one or more sources attributed to the same attacker. "
        "Timestamps are ISO 8601. Supports pagination."
    )
)
async def get_incidents(
    limit:  int = Query(50, ge=1, le=500, description="Maximum incidents to return"),
    offset: int = Query(0,  ge=0,         description="Pagination offset"),
):
    store = _event_store()
    raw_incidents = store.get_incidents(limit=limit * 2, offset=offset)
    items = []
    for inc in raw_incidents:
        inc_id = inc.get("incident_id")
        created_at = inc.get("created_at")
        if not inc_id or not created_at:
            continue
        sources = inc.get("sources", [])
        if isinstance(sources, str):
            try:
                sources = json.loads(sources)
            except Exception:
                sources = [sources] if sources else []
        items.append({
            "incident_id":  inc_id,
            "correlated_at":_normalize_ts(created_at),
            "source_ip":    clean_value(inc.get("source_ip"), "—"),
            "severity":     clean_value(inc.get("severity"), "medium"),
            "sources":      sources,
            "alert_count":  inc.get("alert_count", 0),
            "risk_score":   inc.get("risk_score", 0),
        })
    return {"total": len(items), "incidents": items[:limit]}


@router.get(
    "/correlated",
    response_model=IncidentsListResponse,
    summary="List correlated incidents (dashboard alias)",
    description="Alias for /incidents consumed by the dashboard Correlated Incidents view."
)
async def get_correlated(
    limit:  int = Query(50, ge=1, le=500, description="Maximum incidents to return"),
    offset: int = Query(0,  ge=0,         description="Pagination offset"),
):
    """Alias for /incidents — used by the dashboard HTML."""
    return await get_incidents(limit=limit, offset=offset)


@router.get(
    "/predictions",
    response_model=PredictionsListResponse,
    summary="List live attack-stage forecasts",
    description=(
        "Returns live attack-stage predictions from the DfNetX ML prediction engine. "
        "Each forecast identifies the attacker IP, current kill-chain stage, predicted next stage, "
        "transition probability, and normalized confidence score. "
        "Internal fields (forecast_json, campaign_conf, DB id) are suppressed. "
        "Empty or placeholder campaign values are returned as null."
    )
)
async def get_predictions(
    limit: int = Query(50, ge=1, le=200, description="Maximum forecasts to return"),
):
    from dfnetx_core.prediction_engine.storage.prediction_store import PredictionStore
    from dfnetx_core.config.settings import get_settings
    settings = get_settings()
    store = PredictionStore(db_path=settings.predictions_db)
    predictions = store.get_all(limit=limit * 2)
    forecasts = []
    for p in predictions:
        ip = p.get("source_ip")
        if not ip or ip.lower() in ("unknown", "null", "none", "0.0.0.0", "", "undefined"):
            continue
        _BAD = {"unknown", "null", "none", "n/a", "undefined", ""}
        raw_campaign = (p.get("campaign") or "").strip()
        campaign = None if raw_campaign.lower() in _BAD else raw_campaign
        forecasts.append({
            "source_ip":       ip,
            "predicted_stage": clean_value(p.get("predicted_stage"), "Unknown"),
            "probability":     int(p.get("probability", 0) or 0),
            "current_stage":   clean_value(p.get("current_stage"), ""),
            "campaign":        campaign,
            "risk":            round(p.get("confidence", 0) / 100.0, 2),
            "time":            _normalize_ts(p.get("created_at", "")),
        })
    return {"total": len(forecasts), "live_forecasts": forecasts[:limit]}


@router.get(
    "/investigations",
    response_model=InvestigationsListResponse,
    summary="List automated investigation reports",
    description=(
        "Returns investigation reports generated by the DfNetX Investigation Engine. "
        "Internal report blobs (report_json, report_data) are suppressed from this list view. "
        "Each entry shows the case ID, attacker IP, severity, status, and assigned analyst."
    )
)
async def get_investigations(
    limit: int = Query(100, ge=1, le=500, description="Maximum investigations to return"),
):
    store = _event_store()
    raw_investigations = store.get_investigations(limit=limit * 2)
    items = []
    for inv in raw_investigations:
        inc_id = inv.get("incident_id")
        created_at = inv.get("created_at")
        if not inc_id or not created_at:
            continue
        items.append({
            "incident_id":      inc_id,
            "created_at":       _normalize_ts(created_at),
            "source_ip":        clean_value(inv.get("source_ip"), "—"),
            "severity":         clean_value(inv.get("severity"), "medium"),
            "status":           clean_value(inv.get("status"), "open"),
            "assigned_analyst": clean_value(inv.get("assigned_analyst"), "unassigned"),
        })
    return {"total": len(items), "investigations": items[:limit]}


@router.get(
    "/timeline",
    response_model=TimelineListResponse,
    summary="Get unified event timeline",
    description=(
        "Returns a merged, chronological timeline of both raw events and alerts for a holistic view "
        "of activity. Useful for incident reconstruction and attack path tracing."
    )
)
async def get_timeline(
    limit: int = Query(200, ge=1, le=1000, description="Maximum timeline entries to return"),
):
    store = _event_store()
    timeline = store.get_timeline(limit=limit * 2)
    items = []
    for t in timeline:
        ts = t.get("timestamp")
        label = t.get("description")
        if not ts or not label:
            continue
        items.append({
            "kind":      clean_value(t.get("event_type"), "event"),
            "ts":        _normalize_ts(ts),
            "label":     label,
            "source_ip": clean_value(t.get("source_ip"), "—"),
            "severity":  clean_value(t.get("severity"), "informational"),
        })
    return {"total": len(items), "timeline": items[:limit]}


@router.get("/metrics", response_model=MetricsResponseModel, summary="Get dashboard metrics")
async def get_metrics():
    store = _event_store()
    metrics = store.get_metrics()
    return {
        "total_events": metrics.get("total_events", 0) or 0,
        "total_alerts": metrics.get("total_alerts", 0) or 0,
        "critical_alerts": metrics.get("critical_alerts", 0) or 0,
        "high_alerts": metrics.get("high_alerts", 0) or 0,
        "unique_attackers": metrics.get("unique_attackers", 0) or 0,
        "avg_risk_score": float(metrics.get("avg_risk_score", 0.0) or 0.0),
        "suricata_events": metrics.get("suricata_events", 0) or 0,
        "wazuh_events": metrics.get("wazuh_events", 0) or 0,
        "severity_breakdown": {
            "critical": metrics.get("severity_breakdown", {}).get("critical", 0) or 0,
            "high": metrics.get("severity_breakdown", {}).get("high", 0) or 0,
            "medium": metrics.get("severity_breakdown", {}).get("medium", 0) or 0,
            "low": metrics.get("severity_breakdown", {}).get("low", 0) or 0,
            "informational": metrics.get("severity_breakdown", {}).get("informational", 0) or 0
        }
    }


@router.get("/ioc", response_model=IOCListResponse, summary="Get IOC list")
async def get_iocs(ioc_type: Optional[str] = Query(None), limit: int = Query(100, ge=1, le=500)):
    store = _event_store()
    raw_iocs = store.get_iocs(ioc_type=ioc_type, limit=limit * 2)
    logger.debug("[DashboardAPI] raw_iocs sample: %s", raw_iocs[:5])
    items = []
    for i in raw_iocs:
        if not i.get("value"):
            continue
        id_val = i.get("id")
        if id_val is None:
            logger.warning("[DashboardAPI] Skipping IOC row with missing id: %s", i)
            continue
        try:
            id_val = int(id_val)
        except Exception:
            logger.warning("[DashboardAPI] Skipping IOC row with non-int id: %s", i)
            continue
        items.append({
            "id": id_val,
            "ioc_type": clean_value(i.get("ioc_type"), "ip"),
            "value": i.get("value"),
            "source_ip": clean_value(i.get("source_ip"), "—"),
            "created_at": clean_value(i.get("created_at"), "")
        })
    return {"total": len(items), "iocs": items[:limit]}


@router.get("/mitre", response_model=MitreListResponse, summary="Get MITRE technique distribution")
async def get_mitre():
    store = _event_store()
    hits = store.get_mitre_hits()
    cleaned_hits = []
    for h in hits:
        t_id = h.get("technique_id") or h.get("technique")
        t_name = h.get("name")
        t_tactic = h.get("tactic")
        if not t_id or str(t_id).lower() in ("unknown", "null", "none", "", "n/a"):
            continue
        if t_name in ("Unknown", "unknown", "N/A", "") and t_tactic in ("Unknown", "unknown", "N/A", ""):
            continue
        cleaned_hits.append({
            "technique_id": str(t_id),
            "name": clean_value(t_name, "Security Technique"),
            "tactic": clean_value(t_tactic, "Initial Access"),
            "count": h.get("count", 0)
        })
    return {"total": len(cleaned_hits), "techniques": cleaned_hits}


@router.get("/top-attackers", response_model=AttackersListResponse, summary="Get top attackers")
async def get_top_attackers(limit: int = Query(20, ge=1, le=100)):
    store = _event_store()
    attackers = store.get_top_attackers(limit=limit * 2)
    cleaned_attackers = []
    for att in attackers:
        ip = att.get("source_ip")
        if not ip or ip.lower() in ("unknown", "null", "none", "0.0.0.0", "", "undefined"):
            continue
        cleaned_attackers.append({
            "source_ip": ip,
            "alert_count": att.get("alert_count", 0),
            "max_risk": float(att.get("max_risk", 0.0))
        })
    return {"total": len(cleaned_attackers), "attackers": cleaned_attackers[:limit]}


@router.get("/top-targets", response_model=TargetsListResponse, summary="Get top targets")
async def get_top_targets(limit: int = Query(20, ge=1, le=100)):
    store = _event_store()
    targets = store.get_top_targets(limit=limit * 2)
    cleaned_targets = []
    for t in targets:
        host = t.get("affected_host")
        if not host or host.lower() in ("unknown", "null", "none", "0.0.0.0", "", "undefined"):
            continue
        cleaned_targets.append({
            "affected_host": host,
            "alert_count": t.get("alert_count", 0),
            "max_risk": float(t.get("max_risk", 0.0))
        })
    return {"total": len(cleaned_targets), "targets": cleaned_targets[:limit]}


@router.get("/search", response_model=Dict[str, Any], summary="Search events")
async def search_events(q: str = Query(..., min_length=2), limit: int = Query(50, ge=1, le=200)):
    store = _event_store()
    results = store.search_events(query=q, limit=limit)
    return {"total": len(results), "results": results}


@router.get("/assets", response_model=AssetsListResponse, summary="Get assets")
async def get_assets(limit: int = Query(100, ge=1, le=500)):
    store = _event_store()
    assets = store.get_assets(limit=limit * 2)
    cleaned_assets = []
    for a in assets:
        cleaned_assets.append({
            "asset_id": a.get("asset_id", ""),
            "name": clean_value(a.get("name"), "Generic Asset"),
            "ip_address": clean_value(a.get("ip_address"), "—"),
            "criticality": clean_value(a.get("criticality"), "medium"),
            "owner": clean_value(a.get("owner"), "unassigned")
        })
    return {"total": len(cleaned_assets), "assets": cleaned_assets[:limit]}


@router.get("/users", response_model=UsersListResponse, summary="Get users")
async def get_users(limit: int = Query(100, ge=1, le=500)):
    store = _event_store()
    users = store.get_users(limit=limit * 2)
    cleaned_users = []
    for u in users:
        cleaned_users.append({
            "username": clean_value(u.get("username"), "user"),
            "role": clean_value(u.get("role"), "analyst"),
            "email": clean_value(u.get("email"), "—"),
            "last_login": clean_value(u.get("last_login"), "—")
        })
    return {"total": len(cleaned_users), "users": cleaned_users[:limit]}


@router.get("/status", response_model=StatusResponseModel, summary="Get dashboard system status")
async def get_status():
    store = _event_store()
    try:
        metrics = store.get_metrics()
        return {
            "status":          "online",
            "total_events":    metrics.get("total_events", 0) or 0,
            "total_alerts":    metrics.get("total_alerts", 0) or 0,
            "critical_alerts": metrics.get("critical_alerts", 0) or 0,
            "high_alerts":     metrics.get("high_alerts", 0) or 0,
            "unique_attackers":metrics.get("unique_attackers", 0) or 0,
            "avg_risk_score":  float(metrics.get("avg_risk_score", 0.0) or 0.0),
        }
    except Exception as e:
        logger.error("[DashboardAPI] Status error: %s", e)
        return {"status": "degraded"}


# ── Enterprise Dashboard Prediction Intelligence Widgets (Additive) ───────────

def _get_intel(request: Request):
    intel = getattr(request.app.state.engines, "intelligence", None)
    if intel is None:
        from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
        intel = PredictionIntelligenceLayer()
        request.app.state.engines.intelligence = intel
    return intel


@router.get("/prediction-overview", summary="Widget 1: Top 3 Predicted Attacks")
async def get_prediction_overview(request: Request):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        return {"top_predictions": []}
    live = pred_engine.get_live_forecasts()
    intel = _get_intel(request)
    enriched = intel.enrich_batch(live[:3])
    
    cards = []
    for f in enriched:
        cards.append({
            "attack_name": f.get("attack_name", f.get("next_attack", "Unknown")),
            "severity": f.get("severity", "medium"),
            "probability": f.get("probability", 0),
            "confidence": f.get("confidence", 0),
            "mitre_mapping": {
                "technique": f.get("mitre_technique", ""),
                "tactic": f.get("mitre_tactic", ""),
            },
            "source_ip": f.get("source_ip", "")
        })
    return {"top_predictions": cards}


@router.get("/attack-progression", summary="Widget 2: MITRE 14-Stage Attack Progression")
async def get_attack_progression(request: Request, source_ip: Optional[str] = None):
    intel = _get_intel(request)
    forecast = {}
    if source_ip:
        pred_engine = getattr(request.app.state.engines, "prediction", None)
        if pred_engine:
            forecast = pred_engine.get_forecast_for_ip(source_ip) or {}
    progression = intel.get_attack_progression(forecast)
    return {"stages": progression}


@router.get("/prediction-timeline/{source_ip}", summary="Widget 3: Prediction Timeline for IP")
async def get_prediction_timeline(request: Request, source_ip: str):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")
    forecast = pred_engine.get_forecast_for_ip(source_ip)
    if not forecast:
        raise HTTPException(status_code=404, detail=f"No forecast found for IP '{source_ip}'")
    intel = _get_intel(request)
    timeline = intel.timeline_enricher.enrich(forecast)
    return {"source_ip": source_ip, "timeline": timeline}


@router.get("/prediction-reasoning/{source_ip}", summary="Widget 4: Prediction Reasoning")
async def get_prediction_reasoning(request: Request, source_ip: str):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")
    forecast = pred_engine.get_forecast_for_ip(source_ip)
    if not forecast:
        raise HTTPException(status_code=404, detail=f"No forecast found for IP '{source_ip}'")
    intel = _get_intel(request)
    explanation = intel.explain(forecast)
    return {
        "source_ip": source_ip,
        "why_predicted": explanation.get("reasons", []),
        "supporting_evidence": explanation.get("supporting_evidence", []),
        "supporting_correlation": explanation.get("supporting_correlation", []),
        "mitre_progression": explanation.get("mitre_progression", [])
    }


@router.get("/recommended-response/{source_ip}", summary="Widget 5: Recommended Response")
async def get_recommended_response(request: Request, source_ip: str):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")
    forecast = pred_engine.get_forecast_for_ip(source_ip)
    if not forecast:
        raise HTTPException(status_code=404, detail=f"No forecast found for IP '{source_ip}'")
    intel = _get_intel(request)
    rec = intel.get_recommendation(forecast)
    return {
        "source_ip": source_ip,
        "recommended_actions": rec.get("recommended_actions", []),
        "response_playbook": rec.get("response_playbook"),
        "references": rec.get("references", [])
    }


@router.get("/knowledge-panel/{attack_id}", summary="Widget 6: Knowledge Panel")
async def get_knowledge_panel(request: Request, attack_id: str):
    intel = _get_intel(request)
    entry = intel.skb.get_attack(attack_id)
    if not entry:
        raise HTTPException(status_code=404, detail=f"Attack ID '{attack_id}' not found in SKB")
    return {
        "attack_id": entry.get("attack_id"),
        "attack_name": entry.get("attack_name"),
        "attack_description": entry.get("description"),
        "indicators": entry.get("indicators", []),
        "detection_logic": entry.get("detection_logic"),
        "related_techniques": entry.get("related_techniques", []),
        "severity": entry.get("severity"),
        "mitre_information": {
            "technique": entry.get("mitre_technique"),
            "tactic": entry.get("mitre_tactic"),
        }
    }


