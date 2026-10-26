"""
DfNetX V10 — Enterprise Unified SOC/XDR Platform
Main FastAPI Entrypoint.
"""
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, Request
from dfnetx_core.config.settings import get_settings
from dfnetx_core.config.startup import run_preflight_checks
from dfnetx_core.security.auth import get_current_user, require_soc_analyst

# Setup centralized configuration first
settings = get_settings()
try:
    run_preflight_checks()
except RuntimeError as exc:
    print("Startup validation failed:")
    print(str(exc))
    raise SystemExit(1)

settings.ensure_dirs()

# Ensure default rules exist before engine loads them
from dfnetx_core.rule_define_studio.default_pack import ensure_default_pack
ensure_default_pack(settings.rules_dir)

# Import the engines
from dfnetx_core.threat_engine.engine import DfNetXThreatEngine, get_runtime_profile_summary
from dfnetx_core.prediction_engine.engine import PredictionEngine
from dfnetx_core.investigation_engine.engine import InvestigationStudioEngine
from dfnetx_core.rule_define_studio.studio import RuleStudio
from dfnetx_core.rule_define_studio.hot_reload import RuleReloader
from dfnetx_core.connector_framework.registry import ConnectorRegistry
from dfnetx_core.event_bus.bus import init_bus
# Import all routers
from dfnetx_core.api.threat_routes import router as threat_router
from dfnetx_core.api.prediction_routes import router as prediction_router
from dfnetx_core.api.investigation_routes import router as investigation_router
from dfnetx_core.api.incident_routes import router as incident_router
from dfnetx_core.api.rule_routes import router as rule_router
from dfnetx_core.api.connector_routes import router as connector_router
from dfnetx_core.api.admin_routes import router as admin_router
from dfnetx_core.api.suppression_routes import router as suppression_router
from dfnetx_core.api.dashboard_routes import router as dashboard_router
from dfnetx_core.api.ws_routes import router as ws_router

import time

logger = logging.getLogger("dfnetx.main")

class EnginesState:
    pass

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Start engines and initialize singletons
    logger.info("Starting DfNetX V8 Enterprise SOC/XDR Platform engines...")
    start_time = time.time()
    
    engines = EnginesState()
    
    # 1. Initialize Event Bus
    init_bus(settings.event_bus_db)
    
    # 2. Initialize Core Engines
    engines.threat = DfNetXThreatEngine()
    engines.prediction = PredictionEngine()
    engines.investigation = InvestigationStudioEngine()

    from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
    engines.intelligence = PredictionIntelligenceLayer()

    from dfnetx_core.suppression.suppression_engine import SuppressionEngine
    engines.suppression = SuppressionEngine()

    # 2b. Initialize Persistence + Correlation
    from dfnetx_core.storage.event_store import get_event_store
    from dfnetx_core.threat_engine.correlation.correlation_engine import get_correlation_engine
    engines.event_store = get_event_store()
    engines.correlation = get_correlation_engine()
    
    # 2c. Initialize Pub/Sub Event Bus Subscribers
    from dfnetx_core.event_bus.subscribers import init_subscribers
    init_subscribers(engines)
    
    # 2d. Initialize SOAR
    from dfnetx_core.response_engine.soar_engine import get_soar_engine
    engines.soar = get_soar_engine()
    
    # 3. Initialize Rule Studio
    engines.rule_studio = RuleStudio()
    
    # Start hot reloader
    engines.reloader = RuleReloader(
        engines.threat, 
        [settings.rules_dir, settings.custom_rules_dir]
    )
    engines.reloader.start()
    
    # 4. Initialize Connectors
    engines.connector_registry = ConnectorRegistry()
    
    # 5. Initialize Ingestion Queue Worker
    from dfnetx_core.event_bus.worker import start_ingestion_worker
    engines.ingest_worker = start_ingestion_worker(engines.threat)
    
    # Attach engines to app state for route handlers
    app.state.engines = engines
    app.state.start_time = start_time
    
    logger.info("DfNetX Core Platform successfully started.")
    yield
    
    # Shutdown gracefully
    logger.info("Shutting down DfNetX Core Platform...")
    from dfnetx_core.event_bus.worker import stop_ingestion_worker
    stop_ingestion_worker()
    
    for sub in getattr(engines, "subscribers", []):
        try:
            sub.stop()
        except Exception as e:
            logger.warning(f"[Shutdown] EventBus subscriber stop failed: {e}")

    if getattr(engines, "soar", None):
        try:
            engines.soar.shutdown()
        except Exception as e:
            logger.warning(f"[Shutdown] SOAR engine shutdown failed: {e}")

    logger.info("Shutdown complete.")

# Interactive API docs (/docs, /redoc, /openapi.json) expose the full attack surface,
# so they are disabled unless DFNETX_ENABLE_DOCS=true (intended for local development).
_docs_enabled = settings.ENABLE_DOCS
app = FastAPI(
    title="DfNetX V10 Core Platform",
    version="10.0.0",
    description="Unified DfNetX V10 Cybersecurity Platform",
    lifespan=lifespan,
    docs_url="/docs" if _docs_enabled else None,
    redoc_url="/redoc" if _docs_enabled else None,
    openapi_url="/openapi.json" if _docs_enabled else None,
)

from dfnetx_core.security.headers import SecurityHeadersMiddleware
app.add_middleware(SecurityHeadersMiddleware)

# Include all routers.
# Every API router requires an authenticated caller. Routers that mix reads and
# writes enforce the stricter role per route (require_admin / require_soc_analyst).
# Public exceptions: /ready, /api/v1/admin/health, /api/v1/admin/ready,
# /api/v1/admin/auth/token (checks the API key itself) and the static dashboard.
# The WebSocket router authenticates inside the handler (see ws_routes.py).
_authenticated = [Depends(get_current_user)]
app.include_router(threat_router, prefix="/api/v1/threat", dependencies=_authenticated)
app.include_router(prediction_router, prefix="/api/v1/predictions", dependencies=_authenticated)
app.include_router(investigation_router, prefix="/api/v1/investigations", dependencies=_authenticated)
app.include_router(incident_router, prefix="/api/v1/incidents", dependencies=_authenticated)
app.include_router(rule_router, prefix="/api/v1/rules", dependencies=_authenticated)
app.include_router(connector_router, prefix="/api/v1/connectors", dependencies=_authenticated)
app.include_router(admin_router, prefix="/api/v1/admin")
app.include_router(suppression_router, prefix="/api/v1/suppression", dependencies=_authenticated)
app.include_router(dashboard_router, prefix="/api/v1/dashboard", dependencies=_authenticated)
app.include_router(ws_router)

from dfnetx_core.api.soar_routes import router as soar_router
app.include_router(soar_router, prefix="/api/v1/soar", dependencies=[Depends(require_soc_analyst)])

from dfnetx_core.api.explainability_routes import router as explainability_router
app.include_router(explainability_router, dependencies=_authenticated)

from dfnetx_core.api.knowledge_routes import router as knowledge_router
app.include_router(knowledge_router, prefix="/api/v1/knowledge", dependencies=_authenticated)

import os
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, PlainTextResponse

dashboard_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard")
dashboard_js_path = os.path.join(dashboard_path, "js")
dashboard_css_path = os.path.join(dashboard_path, "css")
os.makedirs(dashboard_css_path, exist_ok=True)

@app.get("/css/style.css")
async def dashboard_css():
    return PlainTextResponse("/* DfNetX dashboard stylesheet fallback */\n", media_type="text/css")

app.mount("/dashboard", StaticFiles(directory=dashboard_path), name="dashboard")
app.mount("/js", StaticFiles(directory=dashboard_js_path), name="dashboard_js")
app.mount("/css", StaticFiles(directory=dashboard_css_path), name="dashboard_css")

@app.get("/")
async def root():
    return FileResponse(os.path.join(dashboard_path, "index.html"))

@app.get("/ready", tags=["Observability"])
def readiness_probe():
    return {"status": "ready", "version": "10.0.0"}

@app.get("/api/v1/trace/{event_id}", tags=["Observability"], dependencies=_authenticated)
def get_pipeline_trace(event_id: str):
    from dfnetx_core.storage.event_store import get_event_store
    return get_event_store().get_lifecycle_trace(event_id)

@app.get("/api/v1/connectors/health", tags=["Observability"], dependencies=_authenticated)
def get_connectors_health():
    from dfnetx_core.storage.event_store import get_event_store
    return get_event_store().get_collector_health()

@app.get("/api/v1/ingest/metrics", tags=["Observability"], dependencies=_authenticated)
def get_ingest_metrics(request: Request):
    engines = getattr(request.app.state, "engines", None)
    worker = getattr(engines, "ingest_worker", None)
    if worker:
        from dfnetx_core.storage.event_store import get_db_lock_metrics
        stats = worker.get_stats()
        stats["sqlite_lock_metrics"] = get_db_lock_metrics()
        stats["runtime_profile"] = get_runtime_profile_summary()
        return stats
    return {"status": "unavailable"}

@app.get("/api/v1/invalid/events", tags=["Observability"], dependencies=_authenticated)
def get_invalid_events(limit: int = 100):
    from dfnetx_core.storage.event_store import get_event_store
    return get_event_store().get_invalid_events(limit)

@app.get("/api/v1/audit/logs", tags=["Observability"], dependencies=_authenticated)
def get_audit_logs(limit: int = 100):
    from dfnetx_core.storage.event_store import get_event_store
    return get_event_store().get_audit_logs(limit)

@app.get("/metrics", tags=["Observability"], dependencies=_authenticated)
def metrics_probe():
    from dfnetx_core.storage.event_store import get_event_store
    db = get_event_store()
    
    # Calculate live pipeline metrics
    health = db.get_collector_health()
    invalid_count = len(db.get_invalid_events(limit=500))
    logs = db.get_audit_logs(limit=100)
    
    # Calculate average rule latency
    avg_latency = 0.0
    try:
        conn = db._connect()
        row = conn.execute("SELECT AVG(execution_time_ms) FROM threat_detections").fetchone()
        avg_latency = float(row[0]) if row and row[0] else 0.0
        conn.close()
    except:
        pass

    return {
        "status": "healthy",
        "engines_active": True,
        "connector_health": health,
        "invalid_event_count": invalid_count,
        "average_rule_execution_latency_ms": round(avg_latency, 2),
        "recent_audit_logs_count": len(logs)
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=settings.HOST, port=settings.PORT, reload=False)
