from dfnetx_core.response_engine.soar import SOAREngine

class ResponseCollector:
    def __init__(self, db_path=None):
        self.db_path = db_path

    def collect(self, source_ip: str, affected_host: str = None, **kwargs) -> dict:
        try:
            engine = SOAREngine()
            if self.db_path:
                engine.db_path = self.db_path
            actions = engine.get_audit_log(limit=50)
            targets = {source_ip, affected_host} - {None, ""}
            matching_actions = [a for a in actions if a.get("target") in targets]
            return {
                "executed": [a for a in matching_actions if a.get("status") in ("success", "executed", "completed")],
                "pending": [a for a in matching_actions if a.get("status") == "pending"],
                "recommended": [a for a in matching_actions if a.get("status") not in ("success", "executed", "completed", "pending")]
            }
        except Exception:
            pass
        return {"executed": [], "pending": [], "recommended": []}
