from dfnetx_core.response_engine.soar import SOAREngine

class ResponseCollector:
    def __init__(self, db_path=None):
        self.db_path = db_path

    def collect(self, source_ip: str, affected_host: str = None, **kwargs) -> list:
        try:
            engine = SOAREngine()
            if self.db_path:
                engine.db_path = self.db_path
            actions = engine.get_audit_log(limit=50)
            targets = {source_ip, affected_host} - {None, ""}
            return [a for a in actions if a.get("target") in targets]
        except Exception:
            pass
        return []
