"""
dfnetx_core/api/soar_routes.py
SOAR API endpoints.
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from typing import List, Optional

router = APIRouter(tags=["SOAR"])


def _get_soar_engine(request: Request):
    engine = getattr(request.app.state.engines, "soar", None)
    if not engine:
        raise HTTPException(status_code=503, detail="SOAR engine offline")
    return engine


def _clean_soar_action(raw: dict) -> dict:
    """Present only analyst-relevant SOAR action fields.
    Hides: payload (internal worker execution JSON dump).
    Converts: simulation_mode bool → human mode label.
    """
    sim = raw.get("simulation_mode", True)
    return {
        "action_id":   raw.get("action_id", ""),
        "incident_id": raw.get("incident_id"),
        "action_type": raw.get("action_type", ""),
        "target":      raw.get("target", ""),
        "status":      raw.get("status", ""),
        "mode":        "simulated" if sim else "live",
        "timestamp":   raw.get("timestamp", ""),
    }


class SOARActionModel(BaseModel):
    action_id:   str           = Field(..., description="Unique SOAR action ID")
    incident_id: Optional[str] = Field(None, description="Associated incident ID")
    action_type: str           = Field(..., description="Action type (e.g. block_ip, isolate_host, notify_analyst)")
    target:      str           = Field(..., description="Target IP address or hostname")
    status:      str           = Field(..., description="Execution status (success | failed | pending)")
    mode:        str           = Field(..., description="Execution mode: 'simulated' or 'live'")
    timestamp:   str           = Field(..., description="Action execution timestamp (ISO 8601)")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "IP block action",
                    "value": {
                        "action_id":   "soar-act-00042",
                        "incident_id": "inc-192.168.1.100-1785082250",
                        "action_type": "block_ip",
                        "target":      "192.168.1.100",
                        "status":      "success",
                        "mode":        "simulated",
                        "timestamp":   "2026-07-27T12:05:00Z"
                    }
                }
            ]
        }
    }


class SOARAuditResponse(BaseModel):
    audit_log: List[SOARActionModel] = Field(..., description="Chronological list of executed SOAR actions")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "value": {
                        "audit_log": [
                            {
                                "action_id":   "soar-act-00042",
                                "incident_id": "inc-192.168.1.100-1785082250",
                                "action_type": "block_ip",
                                "target":      "192.168.1.100",
                                "status":      "success",
                                "mode":        "simulated",
                                "timestamp":   "2026-07-27T12:05:00Z"
                            }
                        ]
                    }
                }
            ]
        }
    }


class SOARStatusResponse(BaseModel):
    status:      str = Field(..., description="SOAR engine status (online | offline)")
    queue_depth: int = Field(..., description="Number of playbooks currently queued")
    workers:     int = Field(..., description="Number of active playbook worker threads")

    model_config = {
        "json_schema_extra": {
            "examples": [{"value": {"status": "online", "queue_depth": 0, "workers": 4}}]
        }
    }


class SOARExecutionResponse(BaseModel):
    action_id: str = Field(..., description="Unique action ID assigned to this execution")
    status:    str = Field(..., description="Execution status (success | failed)")
    message:   str = Field(..., description="Human-readable result message")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "value": {
                        "action_id": "soar-act-00043",
                        "status":    "success",
                        "message":   "IP 192.168.1.100 blocked (simulated)"
                    }
                }
            ]
        }
    }


@router.get("/", response_model=SOARStatusResponse, summary="Get SOAR engine status")
def get_soar_status(request: Request):
    engine = _get_soar_engine(request)
    return engine.get_status()


@router.get(
    "/audit",
    response_model=SOARAuditResponse,
    summary="Get SOAR action audit log",
    description="Returns a chronological log of all SOAR actions executed by the playbook engine."
)
def get_audit_log(request: Request, limit: int = 100):
    engine = _get_soar_engine(request)
    raw_log = engine.get_audit_log(limit)
    return {"audit_log": [_clean_soar_action(a) for a in raw_log]}


@router.post(
    "/execute",
    response_model=SOARExecutionResponse,
    summary="Manually trigger a SOAR action",
    description="Manually executes a SOAR playbook action against the specified target. Runs in simulation mode by default."
)
def trigger_action(request: Request, action_type: str, target: str, incident_id: str = None):
    engine = _get_soar_engine(request)
    result = engine.execute_action(action_type, target, incident_id)
    return {
        "action_id": result.get("action_id", "unknown"),
        "status": result.get("status", "unknown"),
        "message": f"Action {action_type} executed against {target} with status {result.get('status')}"
    }
