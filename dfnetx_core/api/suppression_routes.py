from fastapi import APIRouter, Depends, Request, HTTPException, status
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from dfnetx_core.security.auth import require_admin, require_soc_analyst
from dfnetx_core.suppression.suppression_engine import SuppressionEngine

router = APIRouter(tags=["Suppression"])


# ── Request Models ─────────────────────────────────────────────────────────────

class SuppressionPayload(BaseModel):
    suppression_type: str           = Field(..., description="Type of suppression: ip | rule | host")
    value:            str           = Field(..., description="Value to suppress (IP address, rule ID, or hostname)")
    rule_id:          Optional[str] = Field(None, description="Optional rule ID to scope suppression to a specific rule")
    reason:           Optional[str] = Field("",   description="Reason for suppression (audit trail)")
    expires_at:       Optional[str] = Field(None, description="Optional expiry timestamp (ISO 8601). Null = permanent.")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Suppress a known-safe scanner IP",
                    "value": {
                        "suppression_type": "ip",
                        "value":            "192.168.100.5",
                        "rule_id":          None,
                        "reason":           "Internal vulnerability scanner — authorized traffic",
                        "expires_at":       "2026-08-01T00:00:00Z"
                    }
                },
                {
                    "summary": "Suppress a noisy rule permanently",
                    "value": {
                        "suppression_type": "rule",
                        "value":            "ET INFO DNS Non-Routable Space lookup",
                        "rule_id":          "2027758",
                        "reason":           "High false-positive rate in this environment",
                        "expires_at":       None
                    }
                }
            ]
        }
    }


class MaintenancePayload(BaseModel):
    name:        str           = Field(..., description="Human-readable name for the maintenance window")
    start_time:  str           = Field(..., description="Window start time (ISO 8601)")
    end_time:    str           = Field(..., description="Window end time (ISO 8601)")
    scope:       Optional[str] = Field("global",  description="Scope: global | host | ip")
    scope_value: Optional[str] = Field(None,       description="Scope target (e.g. IP or hostname) when scope is not global")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Scheduled maintenance window",
                    "value": {
                        "name":        "Monthly Patch Tuesday",
                        "start_time":  "2026-08-12T22:00:00Z",
                        "end_time":    "2026-08-13T02:00:00Z",
                        "scope":       "global",
                        "scope_value": None
                    }
                }
            ]
        }
    }


# ── Response Models ─────────────────────────────────────────────────────────────

class SuppressionEntryModel(BaseModel):
    suppression_id:   str           = Field(..., description="Unique suppression entry ID")
    suppression_type: str           = Field(..., description="Type of suppression (ip | rule | host)")
    value:            str           = Field(..., description="Suppressed value")
    rule_id:          Optional[str] = Field(None, description="Rule scope, if applicable")
    reason:           Optional[str] = Field(None, description="Suppression reason")
    created_by:       str           = Field(..., description="Username that created this suppression")
    created_at:       str           = Field(..., description="Creation timestamp (ISO 8601)")
    expires_at:       Optional[str] = Field(None, description="Expiry timestamp, null if permanent")
    active:           bool          = Field(..., description="Whether the suppression is currently active")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Active IP suppression",
                    "value": {
                        "suppression_id":   "sup-00042",
                        "suppression_type": "ip",
                        "value":            "192.168.100.5",
                        "rule_id":          None,
                        "reason":           "Internal scanner",
                        "created_by":       "admin",
                        "created_at":       "2026-07-27T12:00:00Z",
                        "expires_at":       "2026-08-01T00:00:00Z",
                        "active":           True
                    }
                }
            ]
        }
    }


class SuppressionCreateResponse(BaseModel):
    status:         str = Field(..., description="Result status (success | error)")
    suppression_id: str = Field(..., description="ID of the newly created suppression entry")
    message:        str = Field(..., description="Human-readable result message")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {"value": {"status": "success", "suppression_id": "sup-00042", "message": "Suppression created."}}
            ]
        }
    }


class SuppressionDeleteResponse(BaseModel):
    status:  str = Field(..., description="Result status (success | error)")
    message: str = Field(..., description="Human-readable result message")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {"value": {"status": "success", "message": "Suppression entry sup-00042 deleted."}}
            ]
        }
    }


class MaintenanceWindowModel(BaseModel):
    window_id:   str           = Field(..., description="Unique maintenance window ID")
    name:        str           = Field(..., description="Human-readable window name")
    start_time:  str           = Field(..., description="Window start timestamp (ISO 8601)")
    end_time:    str           = Field(..., description="Window end timestamp (ISO 8601)")
    scope:       str           = Field(..., description="Scope: global | host | ip")
    scope_value: Optional[str] = Field(None, description="Scope target if not global")
    created_by:  str           = Field(..., description="Username that created this window")
    active:      bool          = Field(..., description="Whether window is currently active")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Active maintenance window",
                    "value": {
                        "window_id":   "mw-00007",
                        "name":        "Monthly Patch Tuesday",
                        "start_time":  "2026-08-12T22:00:00Z",
                        "end_time":    "2026-08-13T02:00:00Z",
                        "scope":       "global",
                        "scope_value": None,
                        "created_by":  "admin",
                        "active":      True
                    }
                }
            ]
        }
    }


# ── Engine Dependency ──────────────────────────────────────────────────────────

def get_suppression_engine(request: Request) -> SuppressionEngine:
    engine = getattr(request.app.state.engines, "suppression", None)
    if not engine:
        from dfnetx_core.suppression.suppression_engine import SuppressionEngine
        engine = SuppressionEngine()
    return engine


# ── Routes ─────────────────────────────────────────────────────────────────────

@router.post(
    "/",
    response_model=SuppressionCreateResponse,
    summary="Create a suppression rule",
    description=(
        "Creates a new suppression entry to silence alerts from a specific IP, rule, or host. "
        "Requires admin role. Suppression takes effect immediately."
    )
)
async def create_suppression(
    payload: SuppressionPayload,
    user:    dict              = Depends(require_admin),
    engine:  SuppressionEngine = Depends(get_suppression_engine)
):
    try:
        return engine.add_suppression(
            suppression_type=payload.suppression_type,
            value=payload.value,
            rule_id=payload.rule_id,
            reason=payload.reason,
            created_by=user.get("sub", "system"),
            expires_at=payload.expires_at
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get(
    "/",
    response_model=List[SuppressionEntryModel],
    summary="List suppression rules",
    description="Returns the current list of suppression entries. Filterable by type and active status."
)
async def list_suppressions(
    suppression_type: Optional[str] = None,
    active_only:      bool          = True,
    user:             dict          = Depends(require_soc_analyst),
    engine:           SuppressionEngine = Depends(get_suppression_engine)
):
    return engine.list_suppressions(suppression_type=suppression_type, active_only=active_only)


@router.delete(
    "/{suppression_id}",
    response_model=SuppressionDeleteResponse,
    summary="Delete a suppression rule",
    description="Permanently removes a suppression entry. Requires admin role."
)
async def delete_suppression(
    suppression_id: str,
    user:           dict          = Depends(require_admin),
    engine:         SuppressionEngine = Depends(get_suppression_engine)
):
    success = engine.remove_suppression(suppression_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Suppression entry not found or already inactive"
        )
    return {"status": "success", "message": f"Suppression entry {suppression_id} deleted."}


@router.post(
    "/maintenance",
    response_model=MaintenanceWindowModel,
    summary="Create a maintenance window",
    description=(
        "Schedules a maintenance window during which alerts will be suppressed system-wide or for a scoped target. "
        "Requires admin role."
    )
)
async def create_maintenance_window(
    payload: MaintenancePayload,
    user:    dict              = Depends(require_admin),
    engine:  SuppressionEngine = Depends(get_suppression_engine)
):
    try:
        return engine.add_maintenance_window(
            name=payload.name,
            start_time=payload.start_time,
            end_time=payload.end_time,
            scope=payload.scope,
            scope_value=payload.scope_value,
            created_by=user.get("sub", "system")
        )
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.delete(
    "/maintenance/{window_id}",
    response_model=SuppressionDeleteResponse,
    summary="Delete a maintenance window",
    description="Deactivates a maintenance window so alerts are no longer suppressed by it. Requires admin role."
)
async def delete_maintenance_window(
    window_id: str,
    user:      dict              = Depends(require_admin),
    engine:    SuppressionEngine = Depends(get_suppression_engine)
):
    if not engine.remove_maintenance_window(window_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Maintenance window not found or already inactive"
        )
    return {"status": "success", "message": f"Maintenance window {window_id} deleted."}


@router.get(
    "/maintenance",
    response_model=List[MaintenanceWindowModel],
    summary="List maintenance windows",
    description="Returns active or all scheduled maintenance windows."
)
async def list_maintenance_windows(
    active_only: bool          = True,
    user:        dict          = Depends(require_soc_analyst),
    engine:      SuppressionEngine = Depends(get_suppression_engine)
):
    return engine.list_maintenance_windows(active_only=active_only)
