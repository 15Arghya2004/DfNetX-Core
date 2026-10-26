from fastapi import APIRouter, Depends, Request, HTTPException
from pydantic import BaseModel, Field
from typing import List, Optional
from dfnetx_core.security.auth import require_soc_analyst

router = APIRouter(tags=["Investigation"])


def _clean_investigation(raw: dict) -> dict:
    """Present only analyst-relevant investigation fields.
    Hides: report_json (raw JSON string), report_data (internal engine dict).
    Safely derives: alert_count and mitre_techniques from report_data.
    """
    report_data = raw.get("report_data") or {}
    if isinstance(report_data, str):
        import json
        try:
            report_data = json.loads(report_data)
        except Exception:
            report_data = {}

    alerts = report_data.get("alerts", []) or []
    alert_count = len(alerts) if isinstance(alerts, list) else 0

    mitre_techniques = []
    seen_tids = set()

    # Primary source: per-alert mitre_data (populated after ThreatCollector fix)
    for a in (alerts if isinstance(alerts, list) else []):
        for m in (a.get("mitre_data") or []):
            tid = m.get("technique_id") or m.get("id") if isinstance(m, dict) else m
            name = m.get("name") if isinstance(m, dict) else None
            if tid and tid not in ("Unknown", "N/A", "unknown", "") and tid not in seen_tids:
                seen_tids.add(tid)
                entry = {"technique_id": tid}
                if name and name not in ("Unknown", "N/A", "unknown", ""):
                    entry["name"] = name
                mitre_techniques.append(entry)

    # Fallback source: mitre_mapping.technique_details from MitreAnalyzer (always present in report)
    if not mitre_techniques:
        mitre_mapping = report_data.get("mitre_mapping") or {}
        for m in (mitre_mapping.get("technique_details") or []):
            tid = m.get("technique_id", "")
            name = m.get("name", "")
            if tid and tid not in seen_tids:
                seen_tids.add(tid)
                entry = {"technique_id": tid}
                if name:
                    entry["name"] = name
                mitre_techniques.append(entry)


    return {
        "incident_id":      raw.get("incident_id", ""),
        "source_ip":        raw.get("source_ip") or "—",
        "created_at":       raw.get("created_at", ""),
        "severity":         raw.get("severity") or "medium",
        "status":           (raw.get("status") or "OPEN").upper(),
        "assigned_analyst": raw.get("assigned_analyst") or "unassigned",
        "alert_count":      alert_count,
        "mitre_techniques": mitre_techniques[:5],  # cap at 5 for list view
    }


class InvestigationTriggerResponse(BaseModel):
    status:    str = Field(..., description="Trigger status message")
    source_ip: str = Field(..., description="IP address under investigation")

    model_config = {
        "json_schema_extra": {
            "examples": [{"value": {"status": "Investigation triggered", "source_ip": "192.168.1.100"}}]
        }
    }


class InvestigationIncidentModel(BaseModel):
    incident_id:      str            = Field(..., description="Unique incident identifier")
    source_ip:        str            = Field(..., description="Attacking source IP address")
    created_at:       str            = Field(..., description="Investigation creation timestamp")
    severity:         str            = Field(..., description="Calculated severity level")
    status:           str            = Field(..., description="Current case status (open | in_progress | closed)")
    assigned_analyst: Optional[str]  = Field(None, description="SOC analyst assigned to the case")
    alert_count:      int            = Field(..., description="Number of alerts attributed to this incident")
    mitre_techniques: List[dict]     = Field(default=[], description="Observed MITRE ATT&CK techniques (technique_id + name)")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Active investigation — lateral movement",
                    "value": {
                        "incident_id":      "inc-192.168.1.100-1785082250",
                        "source_ip":        "192.168.1.100",
                        "created_at":       "2026-07-27T12:00:00Z",
                        "severity":         "critical",
                        "status":           "in_progress",
                        "assigned_analyst": "analyst-01",
                        "alert_count":      7,
                        "mitre_techniques": [
                            {"technique_id": "T1078", "name": "Valid Accounts"},
                            {"technique_id": "T1021", "name": "Remote Services"}
                        ]
                    }
                }
            ]
        }
    }


@router.post(
    "/generate/{source_ip}",
    response_model=InvestigationTriggerResponse,
    summary="Trigger an investigation for a source IP",
    description="Queues an investigation case for the specified attacker IP. Returns immediately; processing is asynchronous.",
    dependencies=[Depends(require_soc_analyst)],
)
async def generate_investigation(request: Request, source_ip: str, severity: str = "high"):
    invest_engine = getattr(request.app.state.engines, "investigation", None)
    if not invest_engine:
        raise HTTPException(status_code=503, detail="Investigation engine offline")
    invest_engine.trigger_investigation(source_ip, incident_id=None, severity=severity)
    return {"status": "Investigation triggered", "source_ip": source_ip}


@router.get(
    "/incidents",
    response_model=List[InvestigationIncidentModel],
    summary="List all investigation cases",
    description="Returns all active and historical investigation cases with analyst-relevant summary fields."
)
async def get_incidents(request: Request):
    invest_engine = getattr(request.app.state.engines, "investigation", None)
    if not invest_engine:
        raise HTTPException(status_code=503, detail="Investigation engine offline")
    raw_incidents = invest_engine.list_incidents()
    return [_clean_investigation(i) for i in raw_incidents]

