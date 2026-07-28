"""
test_v10_dashboard_explainability.py

Extended integration tests for DfNetX V10 dashboard widgets and explainability endpoints.
Validates: PDF export, dashboard widget integration, explainability lineage, and prediction explainability.
"""
import json
import sys
import os
import logging
from datetime import datetime, timezone
from unittest.mock import Mock, patch, MagicMock

logger = logging.getLogger(__name__)

# Setup path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def test_pdf_export():
    """Verify PDF export includes narrative with prediction_intelligence and generic_origin."""
    from dfnetx_core.investigation_engine.reporting.report_builder import ReportBuilder
    from dfnetx_core.investigation_engine.exporters.pdf_exporter import PDFExporter
    from dfnetx_core.storage.event_store import get_event_store
    
    print("\n[TEST 6] PDF Export with Narrative")
    print("=" * 60)
    
    # Create mock alert
    mock_alert = {
        "alert_id": "pdf-alert-001",
        "rule_id": "rule-pdf",
        "rule_name": "PDF Test Rule",
        "severity": "high",
        "risk_score": 88,
        "source_ip": "10.0.0.50",
        "affected_host": "pdf-target",
        "source_type": "generic",
        "generic_origin": "generic_connector_v10",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mitre_data": [{"technique_id": "T1055", "name": "Process Injection"}],
        "description": "PDF test detection"
    }
    
    store = get_event_store()
    store.store_alert(mock_alert, source_type="generic")
    
    # Build report
    builder = ReportBuilder()
    report = builder.build_report("10.0.0.50", "INC-PDF-001")
    
    # Export to PDF
    exporter = PDFExporter()
    output_path = "/tmp/test_report.pdf"
    try:
        export_result = exporter.export(report, output_path)
        pdf_file_exists = os.path.exists(export_result) if isinstance(export_result, str) else False
        pdf_size = os.path.getsize(export_result) if pdf_file_exists else 0
    except Exception as e:
        logger.error(f"PDF export error: {e}")
        pdf_file_exists = False
        pdf_size = 0
    
    checks = {
        "PDF export returns path": isinstance(export_result, str) if export_result else False,
        "PDF file created": pdf_file_exists,
        "PDF size > 1KB": pdf_size > 1024,
        "Report has prediction_intelligence": "prediction_intelligence" in report,
        "Report has sources_map": "sources_map" in report,
        "Report has generic_origin lineage": report.get("sources_map", {}).get("generic_origins") is not None
    }
    
    passed = 0
    for check_name, result in checks.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {status}: {check_name}")
        if result:
            passed += 1
    
    print(f"\nResult: {passed}/{len(checks)} checks passed")
    return passed == len(checks)


def test_dashboard_prediction_overview():
    """Verify prediction-overview widget consumes prediction_intelligence enrichment."""
    from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
    
    print("\n[TEST 7] Dashboard Prediction Overview Widget")
    print("=" * 60)
    
    # Mock a live forecast
    mock_forecast = {
        "source_ip": "192.168.1.200",
        "current_stage": "Initial Access",
        "next_attack": "Lateral Movement",
        "probability": 75,
        "confidence": 0.82,
        "severity": "high",
        "forecast_json": json.dumps({
            "source_ip": "192.168.1.200",
            "current_stage": "Initial Access",
            "next_attack": "Lateral Movement",
            "probability": 75,
            "confidence": 0.82
        })
    }
    
    # Enrich with PredictionIntelligenceLayer
    intel = PredictionIntelligenceLayer()
    enriched = intel.enrich(mock_forecast)
    
    checks = {
        "Has attack_name": "attack_name" in enriched,
        "Has mitre_technique": "mitre_technique" in enriched,
        "Has mitre_tactic": "mitre_tactic" in enriched,
        "Has recommended_actions": "recommended_actions" in enriched,
        "Has response_playbook": "response_playbook" in enriched,
        "Has explanation": "explanation" in enriched,
        "Preserves source_ip": enriched.get("source_ip") == "192.168.1.200",
        "Preserves probability": enriched.get("probability") == 75,
    }
    
    passed = 0
    for check_name, result in checks.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {status}: {check_name}")
        if result:
            passed += 1
    
    print(f"\nResult: {passed}/{len(checks)} checks passed")
    return passed == len(checks)


def test_dashboard_attack_progression():
    """Verify attack-progression widget gets MITRE stage mapping from intelligence layer."""
    from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
    
    print("\n[TEST 8] Dashboard Attack Progression Widget")
    print("=" * 60)
    
    mock_forecast = {
        "source_ip": "10.50.0.100",
        "current_stage": "Reconnaissance",
        "next_attack": "Resource Development",
        "probability": 60,
        "confidence": 0.71
    }
    
    intel = PredictionIntelligenceLayer()
    progression = intel.get_attack_progression(mock_forecast)
    
    checks = {
        "Returns list of stages": isinstance(progression, list),
        "Has multiple stages": len(progression) > 0,
        "Stages are dicts": all(isinstance(s, dict) for s in progression) if progression else False,
        "Includes tactic field": all(s.get("tactic") for s in progression) if progression else False,
    }
    
    passed = 0
    for check_name, result in checks.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {status}: {check_name}")
        if result:
            passed += 1
    
    print(f"\nResult: {passed}/{len(checks)} checks passed")
    return passed == len(checks)


def test_dashboard_prediction_reasoning():
    """Verify prediction-reasoning widget returns explanation fields from intelligence layer."""
    from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
    
    print("\n[TEST 9] Dashboard Prediction Reasoning Widget")
    print("=" * 60)
    
    mock_forecast = {
        "source_ip": "172.16.0.50",
        "current_stage": "Initial Access",
        "next_attack": "Persistence",
        "probability": 82,
        "confidence": 0.88
    }
    
    intel = PredictionIntelligenceLayer()
    explanation = intel.explain(mock_forecast)
    
    checks = {
        "Returns dict": isinstance(explanation, dict),
        "Has reasons": "reasons" in explanation and isinstance(explanation.get("reasons"), list),
        "Has supporting_evidence": "supporting_evidence" in explanation,
        "Has supporting_correlation": "supporting_correlation" in explanation,
        "Has mitre_progression": "mitre_progression" in explanation,
    }
    
    passed = 0
    for check_name, result in checks.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {status}: {check_name}")
        if result:
            passed += 1
    
    print(f"\nResult: {passed}/{len(checks)} checks passed")
    return passed == len(checks)


def test_dashboard_recommended_response():
    """Verify recommended-response widget returns actions and playbook from intelligence layer."""
    from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
    
    print("\n[TEST 10] Dashboard Recommended Response Widget")
    print("=" * 60)
    
    mock_forecast = {
        "source_ip": "203.0.113.25",
        "current_stage": "Discovery",
        "next_attack": "Lateral Movement",
        "probability": 70,
        "confidence": 0.79
    }
    
    intel = PredictionIntelligenceLayer()
    recommendation = intel.get_recommendation(mock_forecast)
    
    checks = {
        "Returns dict": isinstance(recommendation, dict),
        "Has recommended_actions": "recommended_actions" in recommendation and isinstance(recommendation.get("recommended_actions"), list),
        "Has response_playbook": "response_playbook" in recommendation,
        "Has references": "references" in recommendation,
    }
    
    passed = 0
    for check_name, result in checks.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {status}: {check_name}")
        if result:
            passed += 1
    
    print(f"\nResult: {passed}/{len(checks)} checks passed")
    return passed == len(checks)


def test_explainability_decision_tree():
    """Verify explainability decision tree includes correlation and prediction explanations."""
    from dfnetx_core.investigation_engine.reporting.report_builder import ReportBuilder
    from dfnetx_core.storage.event_store import get_event_store
    
    print("\n[TEST 11] Explainability Decision Tree")
    print("=" * 60)
    
    # Create alert with generic_origin
    mock_alert = {
        "alert_id": "tree-alert-001",
        "rule_id": "rule-tree",
        "rule_name": "Tree Test Rule",
        "severity": "critical",
        "risk_score": 95,
        "source_ip": "10.10.0.100",
        "affected_host": "tree-target",
        "source_type": "generic",
        "generic_origin": "generic_connector_v10",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mitre_data": [{"technique_id": "T1566", "name": "Phishing"}],
        "description": "Tree test"
    }
    
    store = get_event_store()
    store.store_alert(mock_alert, source_type="generic")
    
    # Build report
    builder = ReportBuilder()
    report = builder.build_report("10.10.0.100", "INC-TREE-001")
    
    checks = {
        "Has correlation_explanation": "correlation_explanation" in report,
        "Has prediction_explanation": "prediction_explanation" in report,
        "Has threat_forecast": "threat_forecast" in report,
        "sources_map has generic_origins": "generic_origins" in report.get("sources_map", {}),
        "generic_origins is populated": len(report.get("sources_map", {}).get("generic_origins", [])) > 0,
    }
    
    passed = 0
    for check_name, result in checks.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {status}: {check_name}")
        if result:
            passed += 1
    
    print(f"\nResult: {passed}/{len(checks)} checks passed")
    return passed == len(checks)


def test_explainability_evidence_lineage():
    """Verify evidence lineage preserves generic_origin through graph nodes."""
    from dfnetx_core.investigation_engine.reporting.report_builder import ReportBuilder
    from dfnetx_core.investigation_engine.evidence.evidence_graph import EvidenceGraph
    from dfnetx_core.storage.event_store import get_event_store
    
    print("\n[TEST 12] Explainability Evidence Lineage")
    print("=" * 60)
    
    # Create alert
    mock_alert = {
        "alert_id": "lineage-alert-001",
        "rule_id": "rule-lineage",
        "rule_name": "Lineage Test",
        "severity": "high",
        "risk_score": 80,
        "source_ip": "10.20.0.50",
        "affected_host": "lineage-target",
        "source_type": "generic",
        "generic_origin": "generic_connector_v10",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mitre_data": [{"technique_id": "T1110", "name": "Brute Force"}],
        "description": "Lineage test"
    }
    
    store = get_event_store()
    store.store_alert(mock_alert, source_type="generic")
    
    # Build report which includes evidence_graph
    builder = ReportBuilder()
    report = builder.build_report("10.20.0.50", "INC-LINEAGE-001")
    
    # Check evidence graph
    evidence_graph = report.get("evidence_graph", {})
    nodes = evidence_graph.get("nodes", [])
    
    # Check for alert nodes with generic_origin (either at top level or in payload)
    alert_nodes_with_origin = []
    for node in nodes:
        if node.get("node_type") == "alert" or node.get("type") == "alert":
            # Check both direct field and payload field
            if node.get("generic_origin") or node.get("payload", {}).get("generic_origin"):
                alert_nodes_with_origin.append(node)
    
    checks = {
        "Evidence graph exists": len(nodes) > 0,
        "Alert nodes with generic_origin": len(alert_nodes_with_origin) > 0,
        "Report has sources_map": "sources_map" in report,
        "sources_map populated": len(report.get("sources_map", {}).get("sources_list", [])) > 0,
    }
    
    passed = 0
    for check_name, result in checks.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {status}: {check_name}")
        if result:
            passed += 1
    
    print(f"\nResult: {passed}/{len(checks)} checks passed")
    return passed == len(checks)


def test_explainability_prediction_intelligence():
    """Verify prediction explainability endpoint returns enriched fields from PredictionIntelligenceLayer."""
    from dfnetx_core.prediction_intelligence.intelligence_layer import PredictionIntelligenceLayer
    
    print("\n[TEST 13] Explainability Prediction Intelligence")
    print("=" * 60)
    
    mock_forecast = {
        "source_ip": "198.51.100.100",
        "current_stage": "Execution",
        "next_attack": "Collection",
        "probability": 68,
        "confidence": 0.75,
        "forecast_json": json.dumps({
            "source_ip": "198.51.100.100",
            "current_stage": "Execution",
            "next_attack": "Collection",
            "probability": 68,
            "confidence": 0.75
        })
    }
    
    intel = PredictionIntelligenceLayer()
    enriched = intel.enrich(mock_forecast)
    
    checks = {
        "Has explanation dict": isinstance(enriched.get("explanation"), dict),
        "Has attack_name": enriched.get("attack_name") is not None,
        "Has attack_description": enriched.get("attack_description") is not None,
        "Has mitre_technique": enriched.get("mitre_technique") is not None,
        "Has mitre_tactic": enriched.get("mitre_tactic") is not None,
        "Has recommended_actions list": isinstance(enriched.get("recommended_actions"), list),
        "Has response_playbook field": "response_playbook" in enriched,
        "Has evidence_links": isinstance(enriched.get("evidence_links"), dict),
        "Preserves original forecast fields": enriched.get("source_ip") == "198.51.100.100",
    }
    
    passed = 0
    for check_name, result in checks.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {status}: {check_name}")
        if result:
            passed += 1
    
    print(f"\nResult: {passed}/{len(checks)} checks passed")
    return passed == len(checks)


def run_all_extended_tests():
    """Run all extended V10 validation tests."""
    print("\n" + "=" * 60)
    print("DfNetX V10 EXTENDED VALIDATION")
    print("Dashboard Widgets & Explainability Endpoints")
    print("=" * 60)
    
    results = {}
    
    # Test PDF export
    try:
        results["PDF Export"] = test_pdf_export()
    except Exception as e:
        print(f"  ✗ ERROR: {e}")
        results["PDF Export"] = False
    
    # Test dashboard widgets
    try:
        results["Dashboard Prediction Overview"] = test_dashboard_prediction_overview()
    except Exception as e:
        print(f"  ✗ ERROR: {e}")
        results["Dashboard Prediction Overview"] = False
    
    try:
        results["Dashboard Attack Progression"] = test_dashboard_attack_progression()
    except Exception as e:
        print(f"  ✗ ERROR: {e}")
        results["Dashboard Attack Progression"] = False
    
    try:
        results["Dashboard Prediction Reasoning"] = test_dashboard_prediction_reasoning()
    except Exception as e:
        print(f"  ✗ ERROR: {e}")
        results["Dashboard Prediction Reasoning"] = False
    
    try:
        results["Dashboard Recommended Response"] = test_dashboard_recommended_response()
    except Exception as e:
        print(f"  ✗ ERROR: {e}")
        results["Dashboard Recommended Response"] = False
    
    # Test explainability endpoints
    try:
        results["Explainability Decision Tree"] = test_explainability_decision_tree()
    except Exception as e:
        print(f"  ✗ ERROR: {e}")
        results["Explainability Decision Tree"] = False
    
    try:
        results["Explainability Evidence Lineage"] = test_explainability_evidence_lineage()
    except Exception as e:
        print(f"  ✗ ERROR: {e}")
        results["Explainability Evidence Lineage"] = False
    
    try:
        results["Explainability Prediction Intelligence"] = test_explainability_prediction_intelligence()
    except Exception as e:
        print(f"  ✗ ERROR: {e}")
        results["Explainability Prediction Intelligence"] = False
    
    # Summary
    print("\n" + "=" * 60)
    passed = sum(1 for v in results.values() if v)
    total = len(results)
    
    if passed == total:
        print(f"✓ ALL EXTENDED VALIDATION TESTS PASSED ({passed}/{total})")
        print("\nDfNetX V10 Extended Validation Complete:")
        print("  • PDF export with narrative and generic_origin")
        print("  • Dashboard widget prediction_intelligence integration")
        print("  • Attack progression MITRE mapping")
        print("  • Prediction reasoning and recommended response")
        print("  • Explainability decision trees")
        print("  • Evidence lineage with generic_origin preservation")
        print("  • Prediction intelligence explainability")
    else:
        print(f"✗ SOME TESTS FAILED ({passed}/{total} passed)")
        for test_name, result in results.items():
            status = "✓" if result else "✗"
            print(f"  {status} {test_name}")
    
    print("=" * 60)
    return passed == total


if __name__ == "__main__":
    success = run_all_extended_tests()
    sys.exit(0 if success else 1)
