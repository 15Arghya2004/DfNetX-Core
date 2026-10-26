from fastapi import APIRouter, Depends, Request, HTTPException
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
from dfnetx_core.security.auth import require_soc_analyst
from fastapi.responses import FileResponse, PlainTextResponse
import logging
import os
from dfnetx_core.api.investigation_routes import InvestigationIncidentModel, _clean_investigation

router = APIRouter(tags=["Incident"])

class IncidentAssignResponse(BaseModel):
    status: str = Field(..., description="Action status")
    incident_id: str = Field(..., description="Unique incident identifier")
    assignee: str = Field(..., description="Assigned user")

class IncidentCloseResponse(BaseModel):
    status: str = Field(..., description="Action status")
    incident_id: str = Field(..., description="Unique incident identifier")
    case_status: str = Field(..., description="New case status")

class IncidentReopenResponse(BaseModel):
    status: str = Field(..., description="Action status")
    incident_id: str = Field(..., description="Unique incident identifier")
    case_status: str = Field(..., description="New case status")

@router.get("/{incident_id}", response_model=InvestigationIncidentModel, summary="Get incident details")
async def get_incident(request: Request, incident_id: str):
    invest_engine = getattr(request.app.state.engines, "investigation", None)
    if not invest_engine:
        raise HTTPException(status_code=503, detail="Investigation engine offline")
    
    report = invest_engine.get_incident(incident_id)
    if not report:
        raise HTTPException(status_code=404, detail="Incident not found")
    return _clean_investigation(report)

@router.get("/{incident_id}/export/json", response_class=FileResponse, summary="Export incident to JSON", dependencies=[Depends(require_soc_analyst)])
async def export_json(request: Request, incident_id: str):
    invest_engine = getattr(request.app.state.engines, "investigation", None)
    if not invest_engine:
        raise HTTPException(status_code=503, detail="Investigation engine offline")
        
    try:
        path = invest_engine.export_json(incident_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="JSON export failed or not found")
    return FileResponse(path, media_type='application/json', filename=os.path.basename(path))

@router.get("/{incident_id}/export/pdf", response_class=FileResponse, summary="Export incident to PDF", dependencies=[Depends(require_soc_analyst)])
async def export_pdf(request: Request, incident_id: str, report_type: str = "technical"):
    invest_engine = getattr(request.app.state.engines, "investigation", None)
    if not invest_engine:
        raise HTTPException(status_code=503, detail="Investigation engine offline")
        
    try:
        path = invest_engine.export_pdf(incident_id, report_type=report_type)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="PDF export failed or not found")
    return FileResponse(path, media_type='application/pdf', filename=os.path.basename(path))

@router.post("/{incident_id}/assign", response_model=IncidentAssignResponse, summary="Assign incident case", dependencies=[Depends(require_soc_analyst)])
async def assign_incident(request: Request, incident_id: str, assignee: str):
    invest_engine = getattr(request.app.state.engines, "investigation", None)
    if not invest_engine:
        raise HTTPException(status_code=503, detail="Investigation engine offline")
    
    invest_engine.case_store.assign_case(incident_id, "system", assignee)
    return {"status": "success", "incident_id": incident_id, "assignee": assignee}

@router.post("/{incident_id}/close", response_model=IncidentCloseResponse, summary="Close incident case", dependencies=[Depends(require_soc_analyst)])
async def close_incident(request: Request, incident_id: str):

    invest_engine = getattr(request.app.state.engines, "investigation", None)
    if not invest_engine:
        raise HTTPException(status_code=503, detail="Investigation engine offline")
    
    invest_engine.case_store.update_case_status(incident_id, "CLOSED")

    try:
        report = invest_engine.get_incident(incident_id)
        if report:
            source_ip = report.get("source_ip")
            report_data = report.get("report_data") or {}
            
            body = {}
            try:
                body = await request.json()
            except Exception:
                pass
            
            true_category = body.get("threat_category")
            true_risk = body.get("risk_score")
            
            if not true_category:
                sev_to_cat = {"critical": "exfiltration", "high": "lateral_movement", "medium": "credential_access", "low": "reconnaissance"}
                true_category = sev_to_cat.get(str(report.get("severity")).lower(), "reconnaissance")
            if not true_risk:
                true_risk = float(report_data.get("risk_score") or 60.0)

            from dfnetx_core.ml_engine.engine import get_ml_engine
            from dfnetx_core.normalization.schema import CanonicalEvent
            from datetime import datetime, timezone
            
            ml_engine = get_ml_engine()
            alerts = report_data.get("alerts", [])
            if alerts:
                latest_alert = alerts[-1]
                event_obj = CanonicalEvent(
                    event_id=latest_alert.get("alert_id", ""),
                    timestamp=latest_alert.get("timestamp", datetime.now(timezone.utc).isoformat()),
                    event_type=latest_alert.get("rule_name", "unknown"),
                    severity=latest_alert.get("severity", "medium"),
                    source={"ip": source_ip},
                    destination={"ip": latest_alert.get("affected_host", "")},
                    raw_event=latest_alert
                )
                history = ml_engine.feature_store.get_entity_features(source_ip)
                feat_dict = ml_engine.inference_engine.pipeline.extract_features(event_obj, history)
                x_vec = ml_engine.inference_engine.pipeline.to_vector(feat_dict).tolist()
                
                curr_stage = "Discovery"
                next_stage = "Discovery"
                if len(alerts) > 1:
                    curr_stage = alerts[-2].get("severity", "Discovery")
                    next_stage = latest_alert.get("severity", "Discovery")

                ml_engine.feedback_receiver.submit_feedback(
                    x_vec=x_vec,
                    true_category=true_category,
                    true_risk=true_risk,
                    current_stage=curr_stage,
                    next_stage=next_stage
                )
    except Exception as e:
        logger = logging.getLogger("dfnetx.api.incident")
        logger.error(f"[Feedback] Failed to submit feedback on close: {e}")

    return {"status": "success", "incident_id": incident_id, "case_status": "CLOSED"}

@router.post("/{incident_id}/reopen", response_model=IncidentReopenResponse, summary="Reopen incident case", dependencies=[Depends(require_soc_analyst)])
async def reopen_incident(request: Request, incident_id: str):
    invest_engine = getattr(request.app.state.engines, "investigation", None)
    if not invest_engine:
        raise HTTPException(status_code=503, detail="Investigation engine offline")
    
    invest_engine.case_store.update_case_status(incident_id, "OPEN")
    return {"status": "success", "incident_id": incident_id, "case_status": "OPEN"}
