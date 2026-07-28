from dfnetx_core.storage.event_store import EventStore, get_event_store

class ThreatCollector:
    def __init__(self, db_path=None):
        self.db_path = db_path

    def collect(self, source_ip: str) -> list:
        try:
            if self.db_path:
                store = EventStore(db_path=self.db_path)
            else:
                store = get_event_store()
            # Query both suppressed and unsuppressed alerts
            alerts = store.get_alerts(limit=500, suppressed=False)
            alerts += store.get_alerts(limit=500, suppressed=True)
            
            results = []
            for a in alerts:
                payload = a.get("payload")
                if isinstance(payload, dict):
                    if payload.get("source_ip") == source_ip:
                        # Merge DB columns into payload for investigation completeness
                        for k, v in a.items():
                            if k != "payload" and (k not in payload or not payload[k]):
                                payload[k] = v
                        results.append(payload)
                elif a.get("source_ip") == source_ip:
                    results.append(a)
            return results
        except Exception:
            pass
        return []
