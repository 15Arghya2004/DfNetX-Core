from dfnetx_core.threat_engine.campaign_memory.campaign_store import CampaignStore

class CampaignCollector:
    def __init__(self, db_path=None):
        self.db_path = db_path

    def collect(self, source_ip: str) -> list:
        try:
            store = CampaignStore(db_path=self.db_path)
            campaign = store.get_active_campaign_for_ip(source_ip)
            if campaign:
                return [campaign]
        except Exception:
            pass
        return []
