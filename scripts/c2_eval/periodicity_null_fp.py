"""Null-model false-positive rate of the periodicity test: P(a key fires within 40 connections) for
random (Poisson-like) connection gaps, per tier configuration. SYNTHETIC null model, not labelled data.
Usage: python periodicity_null_fp.py <repo_root>"""
import random, sys, json
sys.path.insert(0, sys.argv[1])
from dfnetx_core.threat_engine.correlation.threshold_engine import ThresholdEngine
def rate(tiers, gaps, n_events=40, keys=20000, seed=5):
    rng = random.Random(seed); hits = 0
    for _ in range(keys):
        t, ts = 0.0, []
        for _ in range(n_events):
            t += gaps(rng); ts.append(t)
            if any(len(ts) >= m and (r := ThresholdEngine._cv(ts[-m:], 10, 0.1)) and r[1] <= cv for m, cv in tiers):
                hits += 1; break
    return hits / keys
res = {}
for name, tiers in {"strict 8/0.15": [(8, .15)], "strict 8/0.15 + relaxed 20/0.35 (shipped)": [(8, .15), (20, .35)],
                    "strict 12/0.15 + relaxed 20/0.30": [(12, .15), (20, .30)]}.items():
    res[name] = {"exp(120s) gaps": rate(tiers, lambda r: r.expovariate(1/120)),
                 "11s+exp(120s) gaps": rate(tiers, lambda r: 11 + r.expovariate(1/120))}
print(json.dumps(res, indent=1))
