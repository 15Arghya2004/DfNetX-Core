"""
Regression tests for failures that were silently swallowed by broad `except` blocks.

1. narrative_generator asset enrichment never ran (`os` not imported, wrong path,
   wrong YAML key) -> reports always showed generic asset defaults.
2. soar_engine.notify_soc referenced `requests` without importing it -> Slack
   notifications never sent even with SLACK_WEBHOOK_URL configured.
"""
from dfnetx_core.investigation_engine.reporting.narrative_generator import NarrativeGenerator
from dfnetx_core.response_engine import soar_engine as soar_mod


def test_known_asset_is_enriched_from_register():
    info = NarrativeGenerator()._build_asset_info({"destination_ip": "10.0.0.5", "destination_host": "10.0.0.5"})
    flat = str(info)
    assert "prod-dc-01" in flat, f"asset register not applied: {info}"


def test_unknown_asset_keeps_existing_defaults():
    info = NarrativeGenerator()._build_asset_info({"destination_ip": "192.0.2.123", "destination_host": "Unknown"})
    flat = str(info)
    assert "infrastructure-team" in flat and "Production" in flat


def test_notify_soc_posts_to_webhook(monkeypatch):
    calls = []

    class _Resp:
        status_code = 200

    def fake_post(url, json=None, timeout=None, **kw):
        calls.append((url, json))
        return _Resp()

    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.example.invalid/T000/B000")
    monkeypatch.setattr(soar_mod.requests, "post", fake_post)
    soar_mod.get_soar_engine()._action_notify_soc({"severity": "high", "source_ip": "198.51.100.5", "risk_score": 80})
    assert len(calls) == 1 and "198.51.100.5" in calls[0][1]["text"]
