"""
dfnetx_core/knowledge/severity/severity_classifier.py

Maps severity string labels to numeric scores and response SLA hours.
Provides severity escalation logic and comparison utilities.
"""
from typing import Optional


# Severity label → numeric score (100 scale, descending)
SEVERITY_SCORES: dict = {
    "critical": 95,
    "high":     75,
    "medium":   50,
    "low":      25,
    "info":     5,
}

# Severity label → SLA response time in hours
SEVERITY_SLA_HOURS: dict = {
    "critical": 1,
    "high":     4,
    "medium":   24,
    "low":      72,
    "info":     168,
}

# Severity label → CSS/UI color class suggestion
SEVERITY_COLOR: dict = {
    "critical": "#ff3b3b",
    "high":     "#ff8c00",
    "medium":   "#ffc107",
    "low":      "#28a745",
    "info":     "#6c757d",
}


class SeverityClassifier:
    """
    Maps severity labels to scores, SLA targets, and display metadata.
    Pure utility class — no I/O, no state.
    """

    def get_score(self, severity: str) -> int:
        """Return numeric score (0–100) for a severity label."""
        return SEVERITY_SCORES.get(severity.lower(), 0)

    def get_sla_hours(self, severity: str) -> int:
        """Return SLA response time in hours for a severity label."""
        return SEVERITY_SLA_HOURS.get(severity.lower(), 72)

    def get_color(self, severity: str) -> str:
        """Return hex color code for a severity label."""
        return SEVERITY_COLOR.get(severity.lower(), "#6c757d")

    def normalize(self, severity: str) -> str:
        """Normalize severity label to lowercase canonical form."""
        s = severity.lower().strip()
        if s in SEVERITY_SCORES:
            return s
        return "low"

    def from_score(self, score: int) -> str:
        """Derive severity label from a numeric score (0–100)."""
        if score >= 85:
            return "critical"
        if score >= 65:
            return "high"
        if score >= 40:
            return "medium"
        if score >= 10:
            return "low"
        return "info"

    def get_metadata(self, severity: str) -> dict:
        """Return full severity metadata dict."""
        norm = self.normalize(severity)
        return {
            "severity":   norm,
            "score":      self.get_score(norm),
            "sla_hours":  self.get_sla_hours(norm),
            "color":      self.get_color(norm),
        }

    def compare(self, severity_a: str, severity_b: str) -> int:
        """
        Compare two severity labels.
        Returns: 1 if a > b, -1 if a < b, 0 if equal.
        """
        sa = self.get_score(severity_a)
        sb = self.get_score(severity_b)
        if sa > sb:
            return 1
        if sa < sb:
            return -1
        return 0
