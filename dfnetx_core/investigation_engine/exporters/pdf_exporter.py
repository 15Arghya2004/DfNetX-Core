import os
import logging
from datetime import datetime

logger = logging.getLogger("dfnetx.investigation.pdf_exporter")

class PDFExporter:
    def export(self, payload: dict, output_path: str, report_type: str = "technical") -> str:
        """
        Generates a valid, multi-page PDF report using pure Python byte assembly.
        No external reportlab or weasyprint required.
        """
        try:
            from dfnetx_core.investigation_engine.reporting.narrative_generator import NarrativeGenerator
            narrative = NarrativeGenerator().generate(payload)
            
            # 1. Gather text content to print
            text_lines = []
            self._add_cover_page(narrative, text_lines)
            self._add_executive_summary(narrative, text_lines)
            
            if report_type == "technical":
                self._add_incident_overview(narrative, text_lines)
                self._add_attack_narrative(narrative, text_lines)
                self._add_timeline(narrative, text_lines)
                self._add_evidence(narrative, text_lines)
                self._add_root_cause(narrative, text_lines)
                self._add_asset_info(narrative, text_lines)
                self._add_mitre_mapping(narrative, text_lines)
                self._add_iocs(narrative, text_lines)
                self._add_correlation_explanation(narrative, text_lines)
                self._add_prediction_explanation(narrative, text_lines)
                self._add_threat_forecast(narrative, text_lines)
                self._add_risk_assessment(narrative, text_lines)
                
            self._add_soar_recommendations(narrative, text_lines)
            self._add_conclusion(narrative, text_lines)
            
            if report_type == "technical":
                self._add_appendix(narrative, text_lines)

            # 2. Paginate text lines (A4 has ~50 lines per page with 15pt spacing)
            lines_per_page = 45
            pages_data = []
            current_page = []
            
            for line, is_bold in text_lines:
                current_page.append((line, is_bold))
                if len(current_page) >= lines_per_page:
                    pages_data.append(current_page)
                    current_page = []
            if current_page:
                pages_data.append(current_page)

            # 3. Assemble PDF byte stream objects
            pdf_bytes = self._assemble_pdf_bytes(payload.get("incident_id", "report"), pages_data)

            # 4. Save file
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            with open(output_path, "wb") as f:
                f.write(pdf_bytes)

            logger.info(f"[PDFExporter] Successfully exported {report_type} PDF report to {output_path}")
            return output_path
        except Exception as e:
            logger.error(f"[PDFExporter] Failed to compile PDF: {e}")
            raise e

    def _wrap_text(self, text: str, max_chars: int = 75) -> list:
        wrapped = []
        for line in text.split("\n"):
            words = line.split(" ")
            curr = ""
            for w in words:
                if len(curr) + len(w) + 1 > max_chars:
                    wrapped.append(curr)
                    curr = w
                else:
                    curr = (curr + " " + w) if curr else w
            if curr:
                wrapped.append(curr)
        return wrapped

    def _add_section_title(self, title: str, lines: list):
        lines.append(("", False))
        lines.append((title, True))
        lines.append(("-" * len(title), False))

    def _add_dict(self, d: dict, lines: list):
        for k, v in d.items():
            k_fmt = str(k).replace("_", " ").title()
            val_str = str(v)
            if isinstance(v, list):
                val_str = ", ".join([str(x) for x in v])
            
            line_str = f"{k_fmt.ljust(25)} : {val_str}"
            for wrapped in self._wrap_text(line_str):
                lines.append((wrapped, False))
        lines.append(("", False))

    def _add_cover_page(self, narrative: dict, lines: list):
        lines.append(("DFNETX INCIDENT DOSSIER", True))
        lines.append(("===================================", False))
        self._add_dict(narrative.get("cover_page", {}), lines)

    def _add_executive_summary(self, narrative: dict, lines: list):
        self._add_section_title("EXECUTIVE SUMMARY", lines)
        for wrapped in self._wrap_text(narrative.get("executive_summary", "")):
            lines.append((wrapped, False))

    def _add_incident_overview(self, narrative: dict, lines: list):
        self._add_section_title("INCIDENT OVERVIEW", lines)
        self._add_dict(narrative.get("incident_overview", {}), lines)

    def _add_attack_narrative(self, narrative: dict, lines: list):
        self._add_section_title("ATTACK NARRATIVE", lines)
        for wrapped in self._wrap_text(narrative.get("attack_narrative", "")):
            lines.append((wrapped, False))

    def _add_timeline(self, narrative: dict, lines: list):
        self._add_section_title("TIMELINE", lines)
        for entry in narrative.get("timeline", []):
            line_str = f"[{entry.get('time_display', 'unknown')}] {entry.get('rule_name', 'Event')}"
            lines.append((line_str, False))

    def _add_evidence(self, narrative: dict, lines: list):
        self._add_section_title("EVIDENCE", lines)
        for ev in narrative.get("evidence", []):
            line_str = f"EVID: {ev.get('evidence_id')} | Source: {ev.get('source_connector')} | Rule: {ev.get('rule')}"
            for wrapped in self._wrap_text(line_str):
                lines.append((wrapped, False))

    def _add_root_cause(self, narrative: dict, lines: list):
        self._add_section_title("ROOT CAUSE ANALYSIS", lines)
        self._add_dict(narrative.get("root_cause_analysis", {}), lines)

    def _add_asset_info(self, narrative: dict, lines: list):
        self._add_section_title("ASSET INFORMATION", lines)
        self._add_dict(narrative.get("asset_information", {}), lines)

    def _add_mitre_mapping(self, narrative: dict, lines: list):
        self._add_section_title("MITRE MAPPING", lines)
        for m in narrative.get("mitre_mapping", []):
            line_str = f"[{m.get('technique_id')}] {m.get('technique')} - Conf: {m.get('confidence')}%"
            for wrapped in self._wrap_text(line_str):
                lines.append((wrapped, False))

    def _add_iocs(self, narrative: dict, lines: list):
        self._add_section_title("INDICATORS OF COMPROMISE", lines)
        for ioc in narrative.get("indicators_of_compromise", []):
            line_str = f"{ioc.get('type')}: {ioc.get('value')} (Source: {ioc.get('source')})"
            for wrapped in self._wrap_text(line_str):
                lines.append((wrapped, False))

    def _add_correlation_explanation(self, narrative: dict, lines: list):
        self._add_section_title("CORRELATION EXPLANATION", lines)
        self._add_dict(narrative.get("correlation_explanation", {}), lines)

    def _add_prediction_explanation(self, narrative: dict, lines: list):
        self._add_section_title("PREDICTION EXPLANATION", lines)
        self._add_dict(narrative.get("prediction_explanation", {}), lines)

    def _add_threat_forecast(self, narrative: dict, lines: list):
        self._add_section_title("THREAT FORECAST", lines)
        self._add_dict(narrative.get("threat_forecast", {}), lines)

    def _add_risk_assessment(self, narrative: dict, lines: list):
        self._add_section_title("RISK ASSESSMENT", lines)
        self._add_dict(narrative.get("risk_assessment", {}), lines)

    def _add_soar_recommendations(self, narrative: dict, lines: list):
        self._add_section_title("SOAR RECOMMENDATIONS", lines)
        for rec in narrative.get("soar_recommendations", []):
            lines.append((f"- {rec}", False))

    def _add_conclusion(self, narrative: dict, lines: list):
        self._add_section_title("CONCLUSION", lines)
        for wrapped in self._wrap_text(narrative.get("conclusion", "")):
            lines.append((wrapped, False))

    def _add_appendix(self, narrative: dict, lines: list):
        self._add_section_title("APPENDIX", lines)
        self._add_dict(narrative.get("appendix", {}), lines)

    def _assemble_pdf_bytes(self, incident_id: str, pages_data: list) -> bytes:
        """
        Assembles PDF document objects and cross-references.
        """
        # PDF Byte writer state
        objects = []
        
        # Helper to register pdf object definition
        def add_obj(data_bytes: bytes) -> int:
            objects.append(data_bytes)
            return len(objects)

        # 1. catalog (Object 1) - reference to pages collection (Object 2)
        catalog_id = 1
        
        # We will define the objects sequentially. Let's reserve IDs.
        # Catalog is Object 1. Pages collection is Object 2.
        # Font resources shared dict is Object 3.
        # Helvetica regular is Object 4.
        # Helvetica bold is Object 5.
        # Page Objects start at Object 6.
        
        pages_count = len(pages_data)
        page_object_ids = []
        for i in range(pages_count):
            page_object_ids.append(6 + 2 * i) # page object references
            
        # Object 1: Catalog
        add_obj(b"<< /Type /Catalog /Pages 2 0 R >>")
        
        # Object 2: Pages Collection
        kids_ref = " ".join(f"{pid} 0 R" for pid in page_object_ids)
        add_obj(f"<< /Type /Pages /Kids [{kids_ref}] /Count {pages_count} >>".encode("ascii"))
        
        # Object 3: Font Resources Dict
        add_obj(b"<< /Font << /F1 4 0 R /F2 5 0 R >> >>")
        
        # Object 4: Font F1 (Helvetica Regular)
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        
        # Object 5: Font F2 (Helvetica Bold)
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

        # Object 6 & up: Page nodes and contents stream objects
        for page_idx, page_lines in enumerate(pages_data):
            page_obj_id = 6 + 2 * page_idx
            contents_obj_id = page_obj_id + 1
            
            # Write page node
            add_obj(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents {contents_obj_id} 0 R /Resources 3 0 R >>".encode("ascii"))
            
            # Compile contents stream for this page
            stream_body = b"BT\n/F1 10 Tf\n14 TL\n50 780 Td\n"
            y_pos = 780
            
            # Print page number header
            stream_body += f"/F2 9 Tf\n450 0 Td\n(Page {page_idx + 1} of {pages_count}) Tj\n-450 -20 Td\n/F1 10 Tf\n".encode("ascii")
            y_pos -= 20

            for line_text, is_bold in page_lines:
                # Sanitize text formatting for PDF strings (escape parentheses)
                escaped_text = line_text.replace("(", "\\(").replace(")", "\\)")
                
                font = "F2" if is_bold else "F1"
                font_size = "11" if is_bold else "10"
                
                # Render text line in PDF
                stream_body += f"/{font} {font_size} Tf\n({escaped_text}) Tj\n0 -15 Td\n".encode("ascii")
                y_pos -= 15

            stream_body += b"ET\n"
            
            # Write contents stream object
            add_obj(f"<< /Length {len(stream_body)} >>\nstream\n".encode("ascii") + stream_body + b"\nendstream")

        # 4. Generate byte compile output
        pdf_bytes = b"%PDF-1.4\n"
        offsets = {}
        for idx, obj in enumerate(objects):
            obj_id = idx + 1
            offsets[obj_id] = len(pdf_bytes)
            pdf_bytes += f"{obj_id} 0 obj\n".encode("ascii") + obj + b"\nendobj\n"
            
        xref_offset = len(pdf_bytes)
        pdf_bytes += b"xref\n"
        pdf_bytes += f"0 {len(objects) + 1}\n".encode("ascii")
        pdf_bytes += b"0000000000 65535 f \n"
        for obj_id in range(1, len(objects) + 1):
            pdf_bytes += f"{offsets[obj_id]:010d} 00000 n \n".encode("ascii")
            
        pdf_bytes += b"trailer\n"
        pdf_bytes += f"<< /Size {len(objects) + 1} /Root 1 0 R >>\n".encode("ascii")
        pdf_bytes += b"startxref\n"
        pdf_bytes += f"{xref_offset}\n".encode("ascii")
        pdf_bytes += b"%%EOF\n"
        
        return pdf_bytes
