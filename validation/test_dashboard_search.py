import json
import tempfile
from pathlib import Path

from dfnetx_core.storage.event_store import EventStore


def test_search_events_returns_raw_events_by_payload_text(tmp_path):
    db_path = tmp_path / 'events.db'
    store = EventStore(db_path=str(db_path))

    payload = {
        'id': 'evt-123',
        'timestamp': '2026-07-28T12:00:00Z',
        'event_type': 'wazuh_alert',
        'rule': {'id': '19004', 'description': 'SCA summary: test'},
        'agent': {'name': 'wazuh.manager'},
    }

    assert store.store_event(payload, source='wazuh') is True

    results = store.search_events('SCA summary', limit=10)

    assert len(results) >= 1
    assert any(r.get('payload', {}).get('id') == 'evt-123' for r in results)
