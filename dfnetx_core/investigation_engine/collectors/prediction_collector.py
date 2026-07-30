import json
from dfnetx_core.config.settings import get_settings
from dfnetx_core.prediction_engine.storage.prediction_store import PredictionStore

class PredictionCollector:
    def __init__(self, db_path=None):
        self.db_path = db_path or get_settings().predictions_db


    def collect(self, source_ip: str) -> dict:
        try:
            store = PredictionStore(db_path=self.db_path)
            live = store.get_live()
            for r in live:
                if r.get("source_ip") == source_ip:
                    if r.get("forecast_json"):
                        try:
                            return json.loads(r["forecast_json"])
                        except Exception:
                            pass
                    return {
                        "source_ip": r.get("source_ip"),
                        "current_stage": r.get("current_stage"),
                        "next_attack": r.get("predicted_stage"),
                        "probability": r.get("probability"),
                        "confidence": r.get("confidence"),
                        "risk_level": r.get("risk_level"),
                        "alert_count": r.get("alert_count"),
                    }
        except Exception:
            pass
        return {}
