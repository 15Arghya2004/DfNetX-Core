"""
dfnetx_core/threat_engine/correlation/threshold_engine.py

Stateful windowed aggregation for RDF rules that declare ``thresholds``.

The executor first evaluates a rule's conditions on each event. Matching
events are then handed to :class:`ThresholdEngine`, which keeps a small
bounded state per ``(rule_id, group key)`` and decides whether the rule
fires. See ``docs/DETECTION_ENGINE.md`` for the rule syntax, the memory
bounds and the known limitations.
"""
import bisect
from array import array
import hashlib
import json
import logging
import math
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone

try:
    from infrastructure.redis_cache import redis_client
except ImportError:
    redis_client = None

logger = logging.getLogger("dfnetx.correlation.threshold")

AGGREGATIONS = ("count", "distinct_count", "sum", "periodicity")

# Fields copied (shallowly, scalars only) into the per-key alert samples.
# Full events are never retained in threshold state.
_SAMPLE_FIELDS = ("event_id", "timestamp", "event_type", "severity", "event", "source",
                  "destination", "user", "host", "process", "threat", "network")
_SAMPLE_STR_MAX = 256


def parse_event_time(value):
    """Return epoch seconds for an event timestamp, or ``None`` if it is absent or unparseable.

    Accepts epoch seconds/milliseconds and ISO-8601 strings (``Z``, ``+00:00``
    and ``+0000`` offsets). Naive timestamps are treated as UTC.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return v / 1000.0 if v > 1e11 else v
    if isinstance(value, str) and value.strip():
        s = value.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


def _slim(event):
    """Small projection of an event for alert timelines (scalars only, strings truncated)."""
    out = {}
    for key in _SAMPLE_FIELDS:
        val = event.get(key)
        if val is None:
            continue
        if isinstance(val, dict):
            val = {k: (v[:_SAMPLE_STR_MAX] if isinstance(v, str) else v)
                   for k, v in val.items() if isinstance(v, (str, int, float, bool))}
        elif isinstance(val, str):
            val = val[:_SAMPLE_STR_MAX]
        elif not isinstance(val, (int, float, bool)):
            continue
        out[key] = val
    return out


def _strip_private(obj):
    """Drop keys added at load time (``_compiled_regex``, ``_indexed_set``) before hashing."""
    if isinstance(obj, dict):
        return {k: _strip_private(v) for k, v in obj.items() if not str(k).startswith("_")}
    if isinstance(obj, list):
        return [_strip_private(v) for v in obj]
    return obj


def rule_fingerprint(rule):
    """Hash of the parts of a rule that determine its aggregation state."""
    material = {k: rule.get(k) for k in ("mode", "conditions", "thresholds", "correlation")}
    blob = json.dumps(_strip_private(material), sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def has_threshold(rule):
    """True when a rule declares a threshold block (and is therefore stateful)."""
    return bool(ThresholdEngine.get_threshold_config(rule))


class _KeyState:
    """Aggregation state for one (rule, group key). Holds timestamps/counters only."""
    __slots__ = ("last_ts", "suppress_until", "suppressed", "events", "data", "samples")

    def __init__(self):
        self.last_ts = float("-inf")
        self.suppress_until = 0.0
        self.suppressed = 0     # matches swallowed by the cooldown since the last alert
        self.events = 0         # matched events since the last alert (or creation)
        self.data = None        # aggregation-specific, see ThresholdEngine._update
        self.samples = None     # list of at most SAMPLE_EVENTS slim projections (newest last)


class ThresholdStateStore:
    """Bounded in-process store: ``rule_id -> OrderedDict(group_key -> _KeyState)``.

    * ``max_keys_per_rule``: a rule at its cap evicts its own least recently
      updated key, so one noisy rule cannot evict the state of other rules.
    * ``max_keys_total``: when the global cap is reached, the least recently
      updated key of the rule holding the most keys is evicted.
    * Idle keys (outside the window and outside cooldown) are expired lazily
      from the least-recently-updated end on each write.

    Eviction loses partial windows, which an attacker can provoke on purpose
    by creating many keys; the counters in ``stats`` make it observable.
    Not thread-safe on its own: :class:`ThresholdEngine` serialises access.
    """

    def __init__(self, max_keys_total=50000, max_keys_per_rule=10000, stats=None):
        self.max_keys_total = int(max_keys_total)
        self.max_keys_per_rule = int(max_keys_per_rule)
        self._rules = {}
        self._total = 0
        self.stats = stats if stats is not None else {}
        for name in ("evicted_rule_cap", "evicted_global_cap", "expired"):
            self.stats.setdefault(name, 0)

    def __len__(self):
        return self._total

    def get(self, rule_id, key):
        od = self._rules.get(rule_id)
        if od is None:
            return None
        st = od.get(key)
        if st is not None:
            od.move_to_end(key)
        return st

    def put(self, rule_id, key, st):
        od = self._rules.get(rule_id)
        if od is None:
            od = self._rules[rule_id] = OrderedDict()
        if key in od:
            od[key] = st
            od.move_to_end(key)
            return
        if len(od) >= self.max_keys_per_rule:
            od.popitem(last=False)
            self._total -= 1
            self.stats["evicted_rule_cap"] += 1
        elif self._total >= self.max_keys_total:
            victim = max(self._rules.values(), key=len)
            if victim:
                victim.popitem(last=False)
                self._total -= 1
                self.stats["evicted_global_cap"] += 1
        od[key] = st
        self._total += 1

    def expire(self, rule_id, watermark, window, limit=8):
        """Drop up to ``limit`` idle keys of a rule, oldest-updated first."""
        od = self._rules.get(rule_id)
        removed = 0
        while od and removed < limit:
            key, st = next(iter(od.items()))
            if st.last_ts >= watermark - window or st.suppress_until > watermark:
                break
            del od[key]
            self._total -= 1
            removed += 1
        if removed:
            self.stats["expired"] += removed

    def drop_rule(self, rule_id):
        od = self._rules.pop(rule_id, None)
        if od:
            self._total -= len(od)

    def clear(self):
        self._rules.clear()
        self._total = 0

    def keys_per_rule(self):
        return {rid: len(od) for rid, od in self._rules.items() if od}


class ThresholdEngine:
    """
    Windowed aggregation over condition-matched events.

    ``thresholds`` keys (``count`` and ``time_window_seconds`` are required):

    count                int    level to reach: events, distinct values, or sum
    time_window_seconds  int    sliding window (event time by default)
    aggregation          str    count | distinct_count | sum | periodicity
                                (default: distinct_count if unique_values_for is set, else count)
    unique_values_for    str    field whose distinct values are counted
    sum_field            str    numeric field summed by aggregation == "sum"
    group_by             list   state key fields (overrides correlation.group_by)
    suppress_seconds     int    per-key cooldown after an alert (default: the window)
    max_entries_per_key  int    cap on retained entries per key (default 512, raised to count if lower)
    time_basis           str    "event" (default) | "processing"
    periodicity          dict   min_events (8), max_cv (0.2), min_interval_seconds (5),
                                merge_seconds (1), trim_fraction (0.1),
                                relaxed: {min_events, max_cv} optional second tier

    Per-key state holds timestamps/counters only (plus at most ``SAMPLE_EVENTS``
    slim event projections for the alert timeline):

    count           newest ``count`` timestamps (array of doubles)
    distinct_count  ``hash(value) -> last seen`` for at most ``count`` values
    sum             ``SUM_BUCKETS`` time buckets of width window/SUM_BUCKETS (two arrays)
    periodicity     newest max(min_events, relaxed.min_events) timestamps (<= 64, array of doubles)
    """

    DEFAULT_MAX_ENTRIES = 512
    HARD_MAX_ENTRIES = 10000
    SAMPLE_EVENTS = 3
    SUM_BUCKETS = 32
    PERIODICITY_MAX_TIMESTAMPS = 64
    DEFAULT_MAX_KEYS_TOTAL = 50000
    DEFAULT_MAX_KEYS_PER_RULE = 10000
    DEFAULT_MAX_FUTURE_SKEW_SECONDS = 300

    def __init__(self, cache_manager=None, max_keys_total=DEFAULT_MAX_KEYS_TOTAL,
                 max_keys_per_rule=DEFAULT_MAX_KEYS_PER_RULE,
                 max_future_skew_seconds=DEFAULT_MAX_FUTURE_SKEW_SECONDS):
        self.cache_manager = cache_manager
        self.stats = {"events": 0, "fired": 0, "suppressed_cooldown": 0,
                      "skipped_missing_group_key": 0, "future_clamped": 0, "no_event_time": 0}
        self.store = ThresholdStateStore(max_keys_total, max_keys_per_rule, stats=self.stats)
        self.max_future_skew = max_future_skew_seconds
        self._lock = threading.Lock()
        self._configs = {}        # rule_id -> (thresholds dict, parsed config)
        self._watermarks = {}     # rule_id -> newest event time seen
        self._fingerprints = {}   # rule_id -> rule_fingerprint()
        if cache_manager is not None and hasattr(cache_manager, "register_threshold_engine"):
            cache_manager.register_threshold_engine(self)

    # ------------------------------------------------------------------ config
    @staticmethod
    def get_threshold_config(rule):
        return (rule.get("thresholds")
                or (rule.get("detection") or {}).get("correlation", {}).get("threshold")
                or (rule.get("correlation") or {}).get("threshold"))

    def _config(self, rule_id, corr):
        cached = self._configs.get(rule_id)
        if cached is not None and cached[0] is corr:
            return cached[1]
        window = max(1.0, float(corr.get("time_window_seconds", 60)))
        uniq = corr.get("unique_values_for")
        agg = corr.get("aggregation") or ("distinct_count" if uniq else "count")
        if agg not in AGGREGATIONS:
            logger.warning("[Threshold] rule %s: unknown aggregation %r, using count", rule_id, agg)
            agg = "count"
        count = max(1, int(math.ceil(float(corr.get("count", 10)))))
        max_entries = min(self.HARD_MAX_ENTRIES,
                          max(count, int(corr.get("max_entries_per_key", self.DEFAULT_MAX_ENTRIES))))
        cfg = {
            "agg": agg,
            "count": count,
            "sum_target": float(corr.get("count", 10)),
            "window": window,
            "suppress": float(corr.get("suppress_seconds", window)),
            "field": uniq if agg == "distinct_count" else corr.get("sum_field"),
            "max_entries": max_entries,
            "basis": corr.get("time_basis", "event"),
        }
        if agg == "periodicity":
            p = corr.get("periodicity") or {}
            tiers = [(max(3, int(p.get("min_events", 8))), float(p.get("max_cv", 0.2)))]
            relaxed = p.get("relaxed")
            if isinstance(relaxed, dict):
                tiers.append((max(3, int(relaxed.get("min_events", 20))), float(relaxed.get("max_cv", 0.35))))
            cfg.update({
                "tiers": tiers,
                "keep": min(self.PERIODICITY_MAX_TIMESTAMPS, max(t[0] for t in tiers)),
                "min_interval": float(p.get("min_interval_seconds", 5)),
                "merge": float(p.get("merge_seconds", 1.0)),
                "trim": min(0.25, max(0.0, float(p.get("trim_fraction", 0.1)))),
            })
        self._configs[rule_id] = (corr, cfg)
        return cfg

    def _event_ts(self, event, basis):
        now = time.time()
        if basis == "processing":
            return now
        ts = parse_event_time(event.get("timestamp"))
        if ts is None:
            self.stats["no_event_time"] += 1
            return now
        if self.max_future_skew is not None and ts > now + self.max_future_skew:
            # A sender cannot push its events "ahead" to stretch or split windows.
            self.stats["future_clamped"] += 1
            return now
        return ts

    # ------------------------------------------------------------- aggregation
    @staticmethod
    def _cv(timestamps, min_interval, trim):
        deltas = sorted(b - a for a, b in zip(timestamps, timestamps[1:]))
        k = int(len(deltas) * trim)
        if k and len(deltas) - 2 * k >= 3:
            deltas = deltas[k:len(deltas) - k]
        if len(deltas) < 2:
            return None
        mean = sum(deltas) / len(deltas)
        if mean < min_interval or mean <= 0:
            return None
        sd = math.sqrt(sum((d - mean) ** 2 for d in deltas) / len(deltas))
        return mean, sd / mean

    def _update(self, st, cfg, ts, val):
        """Add one matched event to ``st`` and return (fired, metric)."""
        agg, window = cfg["agg"], cfg["window"]
        horizon = st.last_ts - window

        if agg == "count":
            data = st.data if st.data is not None else array("d")
            bisect.insort(data, ts)
            drop = bisect.bisect_left(data, horizon)
            keep_from = max(drop, len(data) - min(cfg["count"], cfg["max_entries"]))
            if keep_from:
                del data[:keep_from]
            st.data = data
            return len(data) >= cfg["count"], len(data)

        if agg == "distinct_count":
            data = st.data if st.data is not None else {}
            if val is not None:
                prev = data.get(val)
                data[val] = ts if prev is None else max(prev, ts)
            if len(data) >= cfg["count"] or len(data) > cfg["max_entries"]:
                data = {k: t for k, t in data.items() if t >= horizon}
                if len(data) > cfg["max_entries"]:  # only reachable if count > max_entries
                    newest = sorted(data.items(), key=lambda kv: kv[1])[-cfg["max_entries"]:]
                    data = dict(newest)
            st.data = data
            return len(data) >= cfg["count"], len(data)

        if agg == "sum":
            width = window / self.SUM_BUCKETS
            idx = int(ts // width)
            # two parallel arrays: bucket index (sorted) and bucket total
            idxs, sums = st.data if st.data is not None else (array("q"), array("d"))
            pos = bisect.bisect_left(idxs, idx)
            if pos < len(idxs) and idxs[pos] == idx:
                sums[pos] += val
            else:
                idxs.insert(pos, idx)
                sums.insert(pos, val)
            cut = bisect.bisect_right(idxs, int(st.last_ts // width) - self.SUM_BUCKETS)
            if cut:
                del idxs[:cut]
                del sums[:cut]
            st.data = (idxs, sums)
            total = sum(sums)
            return total >= cfg["sum_target"], total

        # periodicity
        data = st.data if st.data is not None else array("d")
        pos = bisect.bisect_left(data, ts)
        near = ((pos < len(data) and data[pos] - ts <= cfg["merge"])
                or (pos > 0 and ts - data[pos - 1] <= cfg["merge"]))
        if not near:  # one connection reported twice (e.g. flow + tls) counts once
            data.insert(pos, ts)
        drop = bisect.bisect_left(data, horizon)
        keep_from = max(drop, len(data) - cfg["keep"])
        if keep_from:
            del data[:keep_from]
        st.data = data
        for tier, (min_events, max_cv) in enumerate(cfg["tiers"]):
            if len(data) < min_events:
                continue
            res = self._cv(data[-min_events:], cfg["min_interval"], cfg["trim"])
            if res is not None and res[1] <= max_cv:
                return True, {"mean_interval_s": round(res[0], 2), "cv": round(res[1], 3),
                              "events": min_events, "tier": "strict" if tier == 0 else "relaxed"}
        return False, None

    # -------------------------------------------------------------------- main
    def process_event(self, event, rule, matcher, session_key):
        """Adds an already condition-matched event to its window.

        Returns ``(fired, events)``. On fire, ``events`` holds slim samples of
        earlier matches followed by a copy of the current event carrying an
        ``_aggregation`` summary.
        """
        corr = self.get_threshold_config(rule)
        if not corr:
            return False, []
        rule_id = rule.get("rule_id") or rule.get("metadata", {}).get("id")
        cfg = self._config(rule_id, corr)
        ts = self._event_ts(event, cfg["basis"])

        val = None
        if cfg["agg"] == "distinct_count":
            raw = matcher.get_field_value(event, cfg["field"])
            if raw is not None and raw != "":
                val = hash(str(raw))
        elif cfg["agg"] == "sum":
            try:
                val = max(0.0, float(matcher.get_field_value(event, cfg["field"]) or 0))
            except (TypeError, ValueError):
                val = 0.0

        window = cfg["window"]
        with self._lock:
            self.stats["events"] += 1
            wm = self._watermarks.get(rule_id)
            wm = ts if wm is None or ts > wm else wm
            self._watermarks[rule_id] = wm

            st = self.store.get(rule_id, session_key)
            if st is not None and st.last_ts < ts - window and st.suppress_until <= ts:
                # idle beyond the window: start fresh, but keep the count of
                # cooldown-suppressed matches so the next alert can report it
                carried = st.suppressed
                st = _KeyState()
                st.suppressed = carried
            if st is None:
                st = _KeyState()
            if ts > st.last_ts:
                st.last_ts = ts

            fired, out = False, []
            if ts < st.suppress_until:
                st.suppressed += 1
                self.stats["suppressed_cooldown"] += 1
            else:
                fired, metric = self._update(st, cfg, ts, val)
                st.events += 1
                if fired:
                    out = list(st.samples or ())
                    out.append(dict(event, _aggregation={
                        "rule_id": rule_id, "aggregation": cfg["agg"], "metric": metric,
                        "group_key": session_key, "window_s": window,
                        "matched_events": st.events, "suppressed_since_last_alert": st.suppressed,
                    }))
                    st.data = None
                    st.samples = None
                    st.events = 0
                    st.suppressed = 0
                    st.suppress_until = st.last_ts + cfg["suppress"]
                    self.stats["fired"] += 1
                else:
                    if st.samples is None:
                        st.samples = []
                    elif len(st.samples) >= self.SAMPLE_EVENTS:
                        del st.samples[0]
                    st.samples.append(_slim(event))
            self.store.put(rule_id, session_key, st)
            self.store.expire(rule_id, wm, window)
        return fired, out

    def record_skip(self):
        with self._lock:
            self.stats["skipped_missing_group_key"] += 1

    # ------------------------------------------------------- lifecycle / reload
    def sync_rules(self, rules):
        """Drop state only for stateful rules that changed or were removed.

        ``rules`` is the loader's ``{rule_id: rule}`` map. Returns the reset ids.
        """
        new = {}
        for rid, rule in (rules or {}).items():
            if isinstance(rule, dict) and has_threshold(rule):
                new[rule.get("rule_id") or rid] = rule_fingerprint(rule)
        with self._lock:
            reset = [rid for rid, fp in self._fingerprints.items() if new.get(rid) != fp]
            for rid in reset:
                self.store.drop_rule(rid)
                self._configs.pop(rid, None)
                self._watermarks.pop(rid, None)
            self._fingerprints = new
        if reset:
            logger.info("[Threshold] reset state for %d changed/removed rule(s)", len(reset))
        return reset

    def reset(self):
        with self._lock:
            self.store.clear()
            self._configs.clear()
            self._watermarks.clear()

    def get_stats(self):
        with self._lock:
            out = dict(self.stats)
            out["keys_total"] = len(self.store)
            out["keys_per_rule"] = self.store.keys_per_rule()
        return out


class DistributedThresholdEngine:
    """
    Evaluates threshold correlations across multiple distributed workers using Redis.
    """
    def __init__(self, cache, tenant_id="default"):
        self.cache = cache
        self.tenant_id = tenant_id
        self.r = redis_client
        self.prefix = f"tenant:{self.tenant_id}:threshold"

    def evaluate(self, event: dict, rule: dict) -> bool:
        """
        Increments the counter in Redis. If threshold is met, returns True.
        """
        if self.r is None:
            logger.warning("Redis client is not configured. DistributedThresholdEngine bypassed.")
            return False

        rule_id = rule.get("rule_id", rule.get("metadata", {}).get("id"))
        correlation = rule.get("correlation", {})
        
        if correlation.get("type") != "threshold":
            return False
            
        threshold = correlation.get("threshold", 5)
        time_window = correlation.get("time_window_seconds", 60)
        group_by = correlation.get("group_by", ["source.ip"])

        # Extract grouping values to form a unique key
        group_vals = []
        for field in group_by:
            parts = field.split('.')
            val = event
            for p in parts:
                val = val.get(p, {}) if isinstance(val, dict) else val
            if isinstance(val, dict):
                val = "unknown"
            group_vals.append(str(val))

        group_key = ":".join(group_vals)
        counter_key = f"{self.prefix}:{rule_id}:{group_key}"

        # Atomic increment and expire
        with self.r.client.pipeline() as pipe:
            pipe.incr(counter_key)
            pipe.ttl(counter_key)
            results = pipe.execute()
            
            count = results[0]
            ttl = results[1]
            
            if ttl == -1 or ttl == -2:
                self.r.client.expire(counter_key, time_window)

        if count >= threshold:
            self.r.delete(counter_key)
            return True

        return False
