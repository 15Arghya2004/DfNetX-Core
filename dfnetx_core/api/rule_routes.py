from fastapi import APIRouter, Depends, Request, HTTPException
from pydantic import BaseModel, Field
from typing import Dict, Any, List
from dfnetx_core.security.auth import require_admin, require_soc_analyst

router = APIRouter(tags=["Rules"])

class RulePayload(BaseModel):
    rule: Dict[str, Any] = Field(..., description="Rule definition details")

class TestPayload(BaseModel):
    rule: Dict[str, Any] = Field(..., description="Rule to test")
    event: Dict[str, Any] = Field(..., description="Sample event payload to test against")

class RuleActionResponse(BaseModel):
    status: str = Field(..., description="Action status")
    message: str = Field(..., description="Result message")

@router.get("/", response_model=List[Dict[str, Any]], summary="List all rules")
async def list_rules(request: Request):
    rule_studio = getattr(request.app.state.engines, "rule_studio", None)
    if not rule_studio:
        raise HTTPException(status_code=503, detail="Rule Studio offline")
    return rule_studio.list_rules()

@router.post("/", response_model=Dict[str, Any], summary="Create a new rule")
async def create_rule(request: Request, payload: RulePayload, _user: dict = Depends(require_admin)):
    rule_studio = getattr(request.app.state.engines, "rule_studio", None)
    if not rule_studio:
        raise HTTPException(status_code=503, detail="Rule Studio offline")
    try:
        return rule_studio.create_rule(payload.rule)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("/{rule_id}", response_model=Dict[str, Any], summary="Get a specific rule")
async def get_rule(request: Request, rule_id: str):
    rule_studio = getattr(request.app.state.engines, "rule_studio", None)
    if not rule_studio:
        raise HTTPException(status_code=503, detail="Rule Studio offline")
    try:
        rule = rule_studio.get_rule(rule_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule

@router.put("/{rule_id}", response_model=Dict[str, Any], summary="Update a rule")
async def update_rule(request: Request, rule_id: str, payload: RulePayload, _user: dict = Depends(require_admin)):
    rule_studio = getattr(request.app.state.engines, "rule_studio", None)
    if not rule_studio:
        raise HTTPException(status_code=503, detail="Rule Studio offline")
    try:
        return rule_studio.update_rule(rule_id, payload.rule)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.delete("/{rule_id}", response_model=RuleActionResponse, summary="Delete a rule")
async def delete_rule(request: Request, rule_id: str, _user: dict = Depends(require_admin)):
    rule_studio = getattr(request.app.state.engines, "rule_studio", None)
    if not rule_studio:
        raise HTTPException(status_code=503, detail="Rule Studio offline")
    try:
        deleted = rule_studio.delete_rule(rule_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if deleted:
        return {"status": "success", "message": f"Rule {rule_id} deleted."}
    raise HTTPException(status_code=404, detail="Rule not found")

@router.post("/test", response_model=Dict[str, Any], summary="Test a rule against an event")
async def test_rule(request: Request, payload: TestPayload, _user: dict = Depends(require_soc_analyst)):
    tester = getattr(request.app.state.engines, "rule_tester", None)
    if not tester:
        raise HTTPException(status_code=503, detail="Rule Tester offline")
    return tester.test_rule(payload.rule, payload.event)

