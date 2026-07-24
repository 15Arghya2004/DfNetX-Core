from dfnetx_core.threat_engine.context.context_store import ContextStore

class ContextCollector:
    def __init__(self, db_path=None):
        self.db_path = db_path

    def collect(self, source_ip: str) -> dict:
        try:
            store = ContextStore(db_path=self.db_path)
            profile = store.get_context(source_ip)
            if profile:
                return profile.to_dict()
        except Exception:
            pass
        return {}
