from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from dfnetx_core.security.auth import require_admin
import hmac
import time

router = APIRouter(tags=["Admin"])

class HealthResponse(BaseModel):
    status: str = Field(..., description="System overall status (e.g. healthy)")
    uptime_seconds: float = Field(..., description="System uptime in seconds")
    threat_engine: dict = Field(..., description="Threat engine status information")
    prediction_engine: dict = Field(..., description="Prediction engine status information")
    investigation_engine: dict = Field(..., description="Investigation engine status information")

class ReadyResponse(BaseModel):
    status: str = Field(..., description="Readiness status (e.g. ready)")

class TokenResponse(BaseModel):
    access_token: str = Field(..., description="JWT access token")
    token_type: str = Field(..., description="Token type (e.g. bearer)")

@router.get("/health", response_model=HealthResponse, summary="Get overall platform health")
async def get_health(request: Request):
    engines = getattr(request.app.state, "engines", None)
    start_time = getattr(request.app.state, "start_time", time.time())

    threat = getattr(engines, "threat", None) if engines else None
    pred = getattr(engines, "prediction", None) if engines else None
    invest = getattr(engines, "investigation", None) if engines else None

    return {
        "status": "healthy",
        "uptime_seconds": round(time.time() - start_time, 2),
        "threat_engine": threat.get_status() if threat else {"status": "offline"},
        "prediction_engine": pred.get_status() if pred else {"status": "offline"},
        "investigation_engine": invest.get_status() if invest else {"status": "offline"},
    }

@router.get("/ready", response_model=ReadyResponse, summary="Check readiness probe")
async def get_ready():
    return {"status": "ready"}

@router.post("/auth/token", response_model=TokenResponse, summary="Issue authentication token")
async def issue_token(request: Request):
    """Issue a JWT token for admin API key holders."""
    from dfnetx_core.security.auth import create_access_token, get_current_user
    from fastapi.security import APIKeyHeader
    from fastapi import Security
    settings = request.app.extra.get("settings") if hasattr(request.app, "extra") else None
    # Simple: if request carries a valid API key, return a JWT token
    from dfnetx_core.config.settings import get_settings
    cfg = get_settings()
    api_key = request.headers.get("X-API-Key")
    if cfg.AUTH_ENABLED and (
        not api_key
        or not cfg.DFNETX_API_KEY
        or not hmac.compare_digest(api_key.encode("utf-8"), cfg.DFNETX_API_KEY.encode("utf-8"))
    ):
        raise HTTPException(status_code=401, detail="Valid X-API-Key required to issue token")
    token = create_access_token({"sub": "admin_user", "role": "admin"})
    return {"access_token": token, "token_type": "bearer"}


