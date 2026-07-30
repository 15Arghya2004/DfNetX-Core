import pytest

from dfnetx_core.normalization.plugins import normalize_wazuh


def test_normalize_wazuh_handles_string_manager_value():
    raw = {
        "source_type": "wazuh",
        "connector": "wazuh",
        "rule": {"id": "1", "level": 7, "description": "test"},
        "agent": {"name": "x", "ip": "1.1.1.1"},
        "data": {"srcip": "2.2.2.2"},
        "manager": "wazuh-manager",
    }

    evt = normalize_wazuh(raw)

    assert evt.source.hostname == "x"
    assert evt.destination.hostname == "wazuh-manager"
