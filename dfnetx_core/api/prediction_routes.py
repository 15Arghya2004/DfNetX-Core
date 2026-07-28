from fastapi import APIRouter, Depends, Request, HTTPException
from pydantic import BaseModel, Field
from typing import List, Optional
from dfnetx_core.security.auth import require_soc_analyst

router = APIRouter(tags=["Prediction"])


def _derive_risk_level(confidence) -> str:
    """Derive a human-readable risk level from a 0-100 confidence score."""
    try:
        c = int(confidence or 0)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if c >= 85:
        return "CRITICAL"
    if c >= 65:
        return "HIGH"
    if c >= 40:
        return "MEDIUM"
    return "LOW"


def _clean_forecast(raw: dict) -> dict:
    """Convert raw PredictionStore row to analyst-facing dict.
    Hides: forecast_json, campaign_conf, id (DB row).
    Suppresses: empty campaign string.
    Derives: risk_level from confidence if not stored.
    """
    confidence = raw.get("confidence") or 0
    risk_level = raw.get("risk_level") or _derive_risk_level(confidence)
    campaign = (raw.get("campaign") or "").strip() or None
    return {
        "source_ip":       raw.get("source_ip", "—"),
        "current_stage":   raw.get("current_stage") or "—",
        "predicted_stage": raw.get("predicted_stage") or "—",
        "probability":     raw.get("probability", 0),
        "confidence":      confidence,
        "risk_level":      risk_level,
        "campaign":        campaign,
        "alert_count":     raw.get("alert_count", 0),
        "created_at":      raw.get("created_at", ""),
    }




class PredictionForecastModel(BaseModel):
    source_ip:       str           = Field(..., description="Attacker source IP address")
    current_stage:   str           = Field(..., description="Currently identified attack kill-chain stage")
    predicted_stage: str           = Field(..., description="Forecasted next kill-chain stage")
    probability:     int           = Field(..., description="Probability of transition to predicted stage (0–100)")
    confidence:      int           = Field(..., description="Model confidence score (0–100)")
    risk_level:      str           = Field(..., description="Human risk label: LOW | MEDIUM | HIGH | CRITICAL")
    campaign:        Optional[str] = Field(None, description="Associated campaign identifier, if identified")
    alert_count:     int           = Field(..., description="Number of alerts attributed to this attacker")
    created_at:      str           = Field(..., description="Forecast generation timestamp (ISO 8601)")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "summary": "Active lateral movement prediction",
                    "value": {
                        "source_ip":       "192.168.1.100",
                        "current_stage":   "Reconnaissance",
                        "predicted_stage": "Initial Access",
                        "probability":     72,
                        "confidence":      85,
                        "risk_level":      "CRITICAL",
                        "campaign":        "APT-2026-07",
                        "alert_count":     14,
                        "created_at":      "2026-07-27T12:10:00Z"
                    }
                }
            ]
        }
    }


@router.get(
    "/forecast",
    response_model=List[PredictionForecastModel],
    summary="Get live attack-stage forecasts",
    description=(
        "Returns the current set of live attack-stage predictions. Each forecast "
        "identifies the attacker's current kill-chain stage, the most probable next "
        "stage, and a human-readable risk level."
    )
)
async def get_forecast(request: Request):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")
    raw = pred_engine.get_live_forecasts()
    return [_clean_forecast(f) for f in raw]


@router.get(
    "/forecast/{source_ip}",
    response_model=PredictionForecastModel,
    summary="Get forecast for a specific attacker IP",
    description="Returns the latest attack-stage forecast for the specified source IP address."
)
async def get_forecast_for_ip(request: Request, source_ip: str):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")
    forecast = pred_engine.get_forecast_for_ip(source_ip)
    if not forecast:
        raise HTTPException(status_code=404, detail="No forecast found for IP")
    return _clean_forecast(forecast)


@router.get(
    "/history",
    response_model=List[PredictionForecastModel],
    summary="Get prediction history",
    description="Returns historical attack-stage predictions up to the specified limit."
)
async def get_history(request: Request, limit: int = 50):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")
    raw = pred_engine.get_history(limit)
    return [_clean_forecast(h) for h in raw]


# ── Prediction Intelligence Endpoints (additive) ────────────────────────────

def _get_intelligence_layer(request: Request):
    """Get or lazily initialize the PredictionIntelligenceLayer."""
    intel = getattr(request.app.state.engines, "intelligence", None)
    if intel is None:
        from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
        intel = PredictionIntelligenceLayer()
        request.app.state.engines.intelligence = intel
    return intel


@router.get(
    "/intelligence/forecast",
    summary="Get enriched live forecasts with knowledge base intelligence",
    description=(
        "Returns all live forecasts enriched with attack knowledge, MITRE mappings, "
        "recommendations, playbooks, and analyst-friendly explanations."
    ),
)
async def get_enriched_forecast(request: Request):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")
    intel = _get_intelligence_layer(request)
    raw = pred_engine.get_live_forecasts()
    enriched = intel.enrich_batch(raw)
    return {"total": len(enriched), "forecasts": enriched}


@router.get(
    "/intelligence/forecast/{source_ip}",
    summary="Get enriched forecast for a specific attacker IP",
    description="Returns the enriched prediction for a specific source IP with full KB intelligence.",
)
async def get_enriched_forecast_for_ip(request: Request, source_ip: str):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")
    forecast = pred_engine.get_forecast_for_ip(source_ip)
    if not forecast:
        raise HTTPException(status_code=404, detail="No forecast found for IP")
    intel = _get_intelligence_layer(request)
    return intel.enrich(forecast)


@router.get(
    "/intelligence/explain/{source_ip}",
    summary="Get prediction explanation for a specific attacker IP",
    description=(
        "Returns a detailed analyst-facing explanation of WHY the prediction exists, "
        "including reasoning, supporting evidence, MITRE progression, and correlation chain."
    ),
)
async def get_prediction_explanation(request: Request, source_ip: str):
    pred_engine = getattr(request.app.state.engines, "prediction", None)
    if not pred_engine:
        raise HTTPException(status_code=503, detail="Prediction engine offline")
    forecast = pred_engine.get_forecast_for_ip(source_ip)
    if not forecast:
        raise HTTPException(status_code=404, detail="No forecast found for IP")
    intel = _get_intelligence_layer(request)
    return intel.explain(forecast)
