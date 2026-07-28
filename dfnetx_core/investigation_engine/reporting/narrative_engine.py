"""
dfnetx_core/investigation_engine/reporting/narrative_engine.py

NarrativeEngine — Standalone orchestration service wrapper for enterprise reporting.
Reuses NarrativeGenerator, ReportBuilder, ExecutiveSummaryFormatter, LayerTraceReportFormatter, RecommendationReportFormatter.
"""
import logging
from typing import Dict, Any, Optional

from dfnetx_core.investigation_engine.reporting.report_builder import ReportBuilder
from dfnetx_core.investigation_engine.reporting.narrative_generator import NarrativeGenerator
from dfnetx_core.investigation_engine.reporting.executive_summary import ExecutiveSummaryFormatter
from dfnetx_core.investigation_engine.reporting.layer_trace_report import LayerTraceReportFormatter
from dfnetx_core.investigation_engine.reporting.recommendation_report import RecommendationReportFormatter

logger = logging.getLogger("dfnetx.investigation.narrative_engine")

class NarrativeEngine:
    def __init__(self, project_root: Optional[str] = None):
        self.report_builder = ReportBuilder(project_root)
        self.narrative_generator = NarrativeGenerator()
        self.exec_summary_formatter = ExecutiveSummaryFormatter()
        self.layer_trace_formatter = LayerTraceReportFormatter()
        self.recommendation_formatter = RecommendationReportFormatter()

    def build_narrative_dossier(self, source_ip: str, incident_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Orchestrates full incident collection via ReportBuilder and compiles the narrative dossier via NarrativeGenerator.
        """
        raw_report = self.report_builder.build_report(source_ip, incident_id)
        narrative_dossier = self.narrative_generator.generate(raw_report)

        # Attach formatted textual summaries
        narrative_dossier["formatted_executive_summary"] = self.exec_summary_formatter.format(raw_report)
        narrative_dossier["formatted_layer_trace"] = self.layer_trace_formatter.format(raw_report.get("layer_trace", {}))
        narrative_dossier["formatted_recommendations"] = self.recommendation_formatter.format(raw_report.get("response_findings", {}))

        return narrative_dossier
