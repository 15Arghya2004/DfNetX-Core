#!/usr/bin/env python
"""
Examine the loaded rules to understand what events will trigger them
"""
import json

print("Examining Loaded Rules")
print("="*60)

from dfnetx_core.threat_engine.engine import DfNetXThreatEngine

threat_engine = DfNetXThreatEngine()
rules = threat_engine.registry.get_all_rules()

print(f"\nTotal rules loaded: {len(rules)}\n")

# Show first few rules with their conditions
for idx, rule in enumerate(rules[:10]):
    print(f"\n{idx+1}. {rule.get('rule_name', 'Unknown')}")
    print(f"   Rule ID: {rule.get('rule_id', 'Unknown')}")
    print(f"   Severity: {rule.get('severity', 'Unknown')}")
    print(f"   Event Type: {rule.get('event_type', 'Any')}")
    
    # Check conditions
    conditions = rule.get('conditions', {})
    if conditions:
        if 'all' in conditions:
            print(f"   Conditions (ALL must match):")
            for cond in conditions['all'][:3]:
                print(f"     - {cond}")
        if 'any' in conditions:
            print(f"   Conditions (ANY match):")
            for cond in conditions['any'][:3]:
                print(f"     - {cond}")
    
    # Check if it has special fields
    print(f"   Rule keys: {list(rule.keys())[:5]}...")

# Try to find rules that might be easier to trigger
print("\n\n" + "="*60)
print("Looking for rules without complex conditions...")
print("="*60 + "\n")

for rule in rules:
    conditions = rule.get('conditions', {})
    all_conds = conditions.get('all', [])
    any_conds = conditions.get('any', [])
    
    if len(all_conds) <= 2 and len(any_conds) <= 2:
        print(f"\nSimple rule: {rule.get('rule_name', 'Unknown')}")
        print(f"  Conditions: ALL={len(all_conds)}, ANY={len(any_conds)}")
        if all_conds:
            print(f"  ALL conditions: {all_conds}")
        if any_conds:
            print(f"  ANY conditions: {any_conds}")
