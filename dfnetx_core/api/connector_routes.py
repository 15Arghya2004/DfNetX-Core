from fastapi import APIRouter, Depends, Request, HTTPException
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
from dfnetx_core.security.auth import require_admin, require_soc_analyst

router = APIRouter(tags=["Connectors"])

class ConnectorModel(BaseModel):
    name: str = Field(..., description="Name of the connector")
    enabled: bool = Field(..., description="True if the connector is enabled")

class ConnectorActionResponse(BaseModel):
    status: str = Field(..., description="Action status")
    message: str = Field(..., description="Status message detailing the action result")

@router.get("/", response_model=List[ConnectorModel], summary="List all connectors")
async def list_connectors(request: Request):
    registry = getattr(request.app.state.engines, "connector_registry", None)
    if not registry:
        raise HTTPException(status_code=503, detail="Connector Registry offline")
    return registry.get_all_connectors()

@router.post("/{connector_name}/enable", response_model=ConnectorActionResponse, summary="Enable a connector")
async def enable_connector(request: Request, connector_name: str, _user: dict = Depends(require_admin)):
    registry = getattr(request.app.state.engines, "connector_registry", None)
    if not registry:
        raise HTTPException(status_code=503, detail="Connector Registry offline")
    
    registry.enable_connector(connector_name)
    return {"status": "success", "message": f"Connector {connector_name} enabled."}

@router.post("/{connector_name}/disable", response_model=ConnectorActionResponse, summary="Disable a connector")
async def disable_connector(request: Request, connector_name: str, _user: dict = Depends(require_admin)):
    registry = getattr(request.app.state.engines, "connector_registry", None)
    if not registry:
        raise HTTPException(status_code=503, detail="Connector Registry offline")
    
    registry.disable_connector(connector_name)
    return {"status": "success", "message": f"Connector {connector_name} disabled."}

@router.post("/enrich/{ip}", response_model=Dict[str, Any], summary="Enrich an IP address")
async def enrich_ip(request: Request, ip: str, _user: dict = Depends(require_soc_analyst)):
    registry = getattr(request.app.state.engines, "connector_registry", None)
    if not registry:
        raise HTTPException(status_code=503, detail="Connector Registry offline")
    
    return registry.enrich_ip(ip)

