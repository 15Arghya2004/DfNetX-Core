"""Rule-evaluation micro-benchmark (RDFExecutor only: no DB, no ML, no dispatch). SYNTHETIC events.

Usage:
  python microbench.py <repo_root> [--events N] [--tracemalloc]   throughput/latency over the committed rules
  python microbench.py <repo_root> --worstcase                     bytes per threshold key at the retention caps

Not evaluation evidence: single-process timings on whatever machine runs it (see docs/DETECTION_ENGINE.md).
"""
import contextlib
import io
import json
import os
import random
import resource
import statistics
import sys
import time
import tracemalloc

repo = sys.argv[1]
sys.path.insert(0, repo)
os.environ.setdefault("DATA_DIR", "/tmp")
N = int(sys.argv[sys.argv.index("--events") + 1]) if "--events" in sys.argv else 100_000

with contextlib.redirect_stdout(io.StringIO()):
    from dfnetx_core.threat_engine.rdf_runtime.rdf_loader import RDFLoader
    from dfnetx_core.threat_engine.rdf_runtime.rdf_executor import RDFExecutor
    from dfnetx_core.threat_engine.rdf_runtime.rdf_cache import RDFRuleCache
    from dfnetx_core.threat_engine.correlation.threshold_engine import ThresholdEngine
    from dfnetx_core.threat_engine.correlation.sequence_engine import SequenceEngine
    rules = list(RDFLoader([os.path.join(repo, "data", "rule-repository")],
                           os.path.join(repo, "dfnetx_core/threat_engine/schemas/rdf_schema.json")).load_all_rules().values())


def rss_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def throughput():
    cache = RDFRuleCache()
    te = ThresholdEngine(cache)
    ex = RDFExecutor(threshold_engine=te, sequence_engine=SequenceEngine(cache))
    rng = random.Random(1)

    def mk(i):
        t = rng.choice(["flow", "outbound_connection", "auth_failure", "http", "ticket_request", "connection_attempt"])
        return {"event_id": f"e{i}", "event_type": t,
                "timestamp": f"2026-10-19T10:{(i // 60) % 60:02d}:{i % 60:02d}Z",
                "source": {"ip": f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"},  # high-cardinality
                "destination": {"ip": f"10.0.{rng.randint(0, 3)}.{rng.randint(1, 254)}", "port": rng.choice([22, 80, 443, 445, 3389])},
                "http": {"uri": "/index.html", "user_agent": "Mozilla"}, "raw_event": {"service_name": f"svc{rng.randint(0, 9)}"}}

    evs = [mk(i) for i in range(N)]
    trace = "--tracemalloc" in sys.argv
    if trace:
        tracemalloc.start()
    per = []
    t0 = time.perf_counter()
    for e in evs:
        s = time.perf_counter()
        for r in rules:
            ex.execute_rule(e, r)
        per.append((time.perf_counter() - s) * 1e6)
    el = time.perf_counter() - t0
    per.sort()
    out = {"rules": len(rules), "stateful_rules": sum(1 for r in rules if r.get("thresholds")), "events": N,
           "events_per_s": round(N / el), "us_per_event_mean": round(statistics.mean(per), 1),
           "us_per_event_p50": round(per[N // 2], 1), "us_per_event_p95": round(per[int(.95 * N)], 1),
           "us_per_event_p99": round(per[int(.99 * N)], 1), "max_rss_mb": rss_mb()}
    if trace:
        cur, peak = tracemalloc.get_traced_memory()
        out.update({"py_heap_current_MB": round(cur / 2 ** 20, 1), "py_heap_peak_MB": round(peak / 2 ** 20, 1)})
    if hasattr(te, "get_stats"):
        st = te.get_stats()
        out["threshold_stats"] = {k: v for k, v in st.items() if k != "keys_per_rule"}
    print(json.dumps(out))


def worstcase(keys=10_000):
    """Fill `keys` keys per stateful rule right below its firing point; report bytes per key."""
    from dfnetx_core.threat_engine.detection.matcher import EventMatcher
    matcher = EventMatcher()
    rng = random.Random(2)
    base = 1760860800.0  # 2025-10-19
    res = {}
    for rule in [r for r in rules if r.get("thresholds")]:
        th = rule["thresholds"]
        agg = th.get("aggregation", "count")
        window = th["time_window_seconds"]
        count = int(th["count"])
        if agg == "periodicity":
            n = max(th["periodicity"].get("min_events", 8), th["periodicity"].get("relaxed", {}).get("min_events", 0)) + 5
        elif agg == "sum":
            n = ThresholdEngine.SUM_BUCKETS + 4
        else:
            n = max(1, count - 1)   # dedup rules (count 1) fire on the first event and keep a cooldown key
        te = ThresholdEngine(RDFRuleCache(), max_keys_total=10 ** 9, max_keys_per_rule=10 ** 9)
        tracemalloc.start()
        before = tracemalloc.get_traced_memory()[0]
        for k in range(keys):
            tp = base
            for j in range(n):
                if agg == "periodicity":
                    tp += 11 + rng.expovariate(1 / 120)                     # Poisson-like gaps: not periodic
                    t = tp
                elif agg == "sum":
                    t = base + j * window / ThresholdEngine.SUM_BUCKETS
                else:
                    t = base + j * (window / (n + 1))
                ev = {"event_id": f"w{k}-{j}", "event_type": "flow", "timestamp": t,
                      "source": {"ip": f"10.{k // 65536}.{(k // 256) % 256}.{k % 256}", "hostname": f"host-{k}"},
                      "destination": {"ip": f"172.16.{j % 256}.{k % 256}", "port": 1000 + j},
                      "user": {"name": f"user{k}"}, "process": {"name": f"tool{j}.exe", "command_line": "x" * 200},
                      "network": {"bytes_out": 1}, "raw_event": {"service_name": f"spn{j}", "blob": "y" * 2000}}
                te.process_event(ev, rule, matcher, f"key-{k}")
        used = tracemalloc.get_traced_memory()[0] - before
        tracemalloc.stop()
        st = te.get_stats()
        assert st["keys_total"] == keys, (rule["rule_name"], st)
        # a few random-gap periodicity keys can pass the CV test (null-model false positives); their
        # state is reset on fire, so bytes_per_key slightly underestimates for that rule
        res[rule["rule_name"]] = {"aggregation": agg, "entries_per_key": n, "bytes_per_key": round(used / keys),
                                  "keys_fired": st["fired"]}
    worst = max(v["bytes_per_key"] for v in res.values())
    print(json.dumps({"keys_per_rule_measured": keys, "per_rule": res, "max_bytes_per_key": worst,
                      "global_key_cap": ThresholdEngine.DEFAULT_MAX_KEYS_TOTAL,
                      "worst_case_state_MB_at_global_cap": round(worst * ThresholdEngine.DEFAULT_MAX_KEYS_TOTAL / 2 ** 20, 1)},
                     indent=1))


if __name__ == "__main__":
    worstcase() if "--worstcase" in sys.argv else throughput()
