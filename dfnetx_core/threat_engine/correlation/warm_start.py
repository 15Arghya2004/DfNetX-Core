"""
dfnetx_core/threat_engine/correlation/warm_start.py

Warm start for threshold state: threshold windows and cooldowns live in
memory, so a restart would lose partial windows (missed detections) and
cooldowns (one duplicate alert per active key). On boot the engine re-feeds
the normalized events stored during the last ``max(time_window_seconds)``
through the stateful rules only. Alerts produced during the replay are
discarded (muted); only the state is kept.
"""
import logging
import time

from dfnetx_core.threat_engine.correlation.threshold_engine import ThresholdEngine, has_threshold

logger = logging.getLogger("dfnetx.correlation.warm_start")

DEFAULT_MAX_EVENTS = 100000
DEFAULT_TIME_BUDGET_SECONDS = 30.0


def replay_horizon_seconds(rules):
    """Largest ``time_window_seconds`` among stateful rules (0 when there are none)."""
    windows = [float(ThresholdEngine.get_threshold_config(r).get("time_window_seconds", 60))
               for r in rules if has_threshold(r)]
    return max(windows) if windows else 0.0


def replay_recent_events(executor, rules, event_source, max_events=DEFAULT_MAX_EVENTS,
                         time_budget_seconds=DEFAULT_TIME_BUDGET_SECONDS):
    """Rebuild threshold state from recently stored normalized events.

    ``event_source`` must provide ``get_recent_normalized_events(since_seconds, limit)``
    returning payload dicts oldest first. Returns a summary dict.
    """
    stateful = [r for r in rules if has_threshold(r)]
    horizon = replay_horizon_seconds(stateful)
    summary = {"stateful_rules": len(stateful), "horizon_seconds": horizon, "events_read": 0,
               "events_replayed": 0, "muted_fires": 0, "truncated_by_limit": False,
               "stopped_by_time_budget": False, "elapsed_seconds": 0.0}
    if not stateful or horizon <= 0:
        return summary

    start = time.perf_counter()
    events = event_source.get_recent_normalized_events(horizon, max_events)
    summary["events_read"] = len(events)
    summary["truncated_by_limit"] = len(events) >= max_events
    for i, event in enumerate(events):
        if not isinstance(event, dict):
            continue
        if (i & 0x3FF) == 0 and time.perf_counter() - start > time_budget_seconds:
            summary["stopped_by_time_budget"] = True
            break
        for rule in stateful:
            fired, _ = executor.execute_rule(event, rule)
            if fired:
                summary["muted_fires"] += 1
        summary["events_replayed"] += 1
    summary["elapsed_seconds"] = round(time.perf_counter() - start, 3)
    return summary
