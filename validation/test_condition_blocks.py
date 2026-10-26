"""
Condition-block semantics (finding C2b).

A block's ``all``, ``any`` and ``none`` lists are combined with AND. Before the
fix, a block that contained both ``all`` and ``any`` returned after ``all`` and
ignored ``any``, so e.g. every Suricata ``http`` event fired "Suricata Web
Application Attack". Pure unit tests: no DB, no server.
"""
from dfnetx_core.threat_engine.detection.matcher import EventMatcher
from dfnetx_core.threat_engine.rdf_runtime.rdf_executor import RDFExecutor
from dfnetx_core.threat_engine.rdf_runtime.rdf_parser import RDFConditionParser

WEB_RULE = {
    "rule_id": "c2b-web",
    "conditions": {
        "all": [{"field": "event_type", "operator": "equals", "value": "http"}],
        "any": [
            {"field": "http.uri", "operator": "contains", "value": "<script>"},
            {"field": "http.uri", "operator": "contains", "value": "' or '"},
        ],
    },
}

EXCLUSION_RULE = {
    "rule_id": "c2b-none",
    "conditions": {
        "all": [{"field": "event_type", "operator": "equals", "value": "flow"}],
        "none": [
            {"field": "destination.ip", "operator": "cidr", "value": "10.0.0.0/8"},
            {"field": "destination.port", "operator": "equals", "value": 9100},
        ],
    },
}


def _http(uri):
    return {"event_type": "http", "http": {"uri": uri}}


def _flow(dst, port=443):
    return {"event_type": "flow", "destination": {"ip": dst, "port": port}}


def test_executor_requires_any_when_all_is_present():
    ex = RDFExecutor()
    assert ex.execute_rule(_http("/index.html"), WEB_RULE)[0] is False
    assert ex.execute_rule(_http("/q=<script>alert(1)</script>"), WEB_RULE)[0] is True
    # all fails -> no match even if any holds
    assert ex.execute_rule({"event_type": "dns", "http": {"uri": "<script>"}}, WEB_RULE)[0] is False


def test_matcher_requires_any_when_all_is_present():
    m = EventMatcher()
    assert m.evaluate_rule(_http("/index.html"), WEB_RULE) is False
    assert m.evaluate_rule(_http("/a' or '1'='1"), WEB_RULE) is True


def test_any_only_and_all_only_blocks_unchanged():
    ex = RDFExecutor()
    any_only = {"rule_id": "a", "conditions": {"any": WEB_RULE["conditions"]["any"]}}
    all_only = {"rule_id": "b", "conditions": {"all": WEB_RULE["conditions"]["all"]}}
    assert ex.execute_rule(_http("/x<script>"), any_only)[0] is True
    assert ex.execute_rule(_http("/x"), any_only)[0] is False
    assert ex.execute_rule(_http("/x"), all_only)[0] is True


def test_none_block_excludes_in_executor_and_matcher():
    ex, m = RDFExecutor(), EventMatcher()
    for evaluate in (lambda e: ex.execute_rule(e, EXCLUSION_RULE)[0], lambda e: m.evaluate_rule(e, EXCLUSION_RULE)):
        assert evaluate(_flow("10.0.0.5")) is False          # excluded by CIDR
        assert evaluate(_flow("8.8.8.8", 9100)) is False     # excluded by port
        assert evaluate(_flow("8.8.8.8")) is True


def test_nested_block_with_none():
    ex = RDFExecutor()
    rule = {"rule_id": "n", "conditions": {"all": [
        {"field": "event_type", "operator": "equals", "value": "flow"},
        {"none": [{"field": "destination.port", "operator": "equals", "value": 53}]},
    ]}}
    assert ex.execute_rule(_flow("8.8.8.8", 53), rule)[0] is False
    assert ex.execute_rule(_flow("8.8.8.8", 443), rule)[0] is True


def test_parser_compiles_none_block():
    rule = {"conditions": {"none": [{"field": "x", "operator": "in_list", "value": ["A", "b"]}]}}
    compiled = RDFConditionParser().compile_rule_conditions(rule)
    assert compiled["conditions"]["none"][0]["_indexed_set"] == {"a", "b"}
