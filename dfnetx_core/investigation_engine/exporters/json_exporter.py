import json
import os
import logging

logger = logging.getLogger("dfnetx.investigation.json_exporter")

class JSONExporter:
    def export(self, payload: dict, output_path: str) -> str:
        """
        Exports the incident report payload as a JSON file.

        The payload from ReportStore.get_incident() has DB-level fields at the
        top level (incident_id, source_ip, severity, report_json, report_data …)
        with the full V10 master report nested inside ``report_data``.

        This exporter **flattens** report_data into the top-level document so
        that all standard V10 fields (threat_findings, prediction_intelligence,
        sources_map, evidence_graph, timeline, mitre_mapping, …) are accessible
        at the root of the exported JSON — matching the documented API contract.

        Parameters:
            payload     : dict returned by ReportStore.get_incident()
            output_path : path where the file will be saved

        Returns:
            str: Path to the generated JSON file
        """
        try:
            # Build the flat export document
            # Start with the DB-level metadata fields
            export_doc = {
                "incident_id":       payload.get("incident_id"),
                "source_ip":         payload.get("source_ip"),
                "severity":          payload.get("severity"),
                "destination_host":  payload.get("destination_host"),
                "attacker_origin":   payload.get("attacker_origin"),
                "first_seen":        payload.get("first_seen"),
                "last_seen":         payload.get("last_seen"),
                "status":            payload.get("status"),
                "assigned_analyst":  payload.get("assigned_analyst"),
                "resolution_notes":  payload.get("resolution_notes"),
                "created_at":        payload.get("created_at"),
            }

            # Merge the full V10 master report from report_data (or report_json)
            report_data = payload.get("report_data")
            if not isinstance(report_data, dict) or not report_data:
                # Fallback: try to parse report_json string directly
                rj = payload.get("report_json", "")
                if rj:
                    try:
                        report_data = json.loads(rj)
                    except Exception:
                        report_data = {}
            if (not isinstance(report_data, dict) or not report_data) and "report_data" not in payload \
                    and "report_json" not in payload:
                # A flat ReportBuilder report (no ReportStore wrapper) - export it as-is,
                # consistent with PDF export (`report.get("report_data") or report`).
                report_data = payload

            if isinstance(report_data, dict) and report_data:
                # Merge ALL report_data fields into the top-level document.
                # DB metadata fields take precedence for identity fields;
                # everything else comes from the master report.
                for key, value in report_data.items():
                    if key not in export_doc or export_doc[key] is None:
                        export_doc[key] = value
                    elif key not in ("incident_id", "source_ip", "severity",
                                     "destination_host", "attacker_origin",
                                     "first_seen", "last_seen", "status",
                                     "assigned_analyst", "resolution_notes",
                                     "created_at"):
                        # For non-identity keys, prefer report_data value
                        # (it is richer — from ReportBuilder)
                        export_doc[key] = value

                # Ensure the nested report_data is also present for compatibility
                # (not for flat reports, which would otherwise be duplicated in the file)
                if report_data is not payload:
                    export_doc["report_data"] = report_data

            # Ensure parent directories exist
            os.makedirs(os.path.dirname(output_path), exist_ok=True)

            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(export_doc, f, indent=2, default=str)

            logger.info(f"[JSONExporter] Successfully exported report to {output_path}")
            return output_path
        except Exception as e:
            logger.error(f"[JSONExporter] Failed to export JSON: {e}")
            raise e

