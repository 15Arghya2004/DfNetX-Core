"""
dfnetx_core/ml_engine/explainability.py
ML Explainability Engine computing linear feature attributions (SHAP-like contributions) and reasoning.
"""
import numpy as np

class ExplainabilityEngine:
    @staticmethod
    def explain_risk(x_vec: np.ndarray, weights: np.ndarray, feature_names: list) -> dict:
        """
        Calculates linear contribution (weight * feature_value) for risk regression.
        Returns a dictionary of features and their numeric attributions.
        """
        contributions = {}
        for idx, name in enumerate(feature_names):
            val = float(x_vec[idx])
            w = float(weights[idx])
            contrib = w * val
            if abs(contrib) > 0.001:
                contributions[name] = float(round(contrib, 3))
        return contributions

    @staticmethod
    def build_reason_string(contributions: dict) -> str:
        """Converts attributions into a concise explanation string."""
        if not contributions:
            return "Risk scoring is based on baseline parameters (default asset criticality and signature severity)."
        
        sorted_contrib = sorted(contributions.items(), key=lambda item: abs(item[1]), reverse=True)
        top_3 = sorted_contrib[:3]
        
        reasons = []
        for name, score in top_3:
            impact = "increased" if score > 0 else "decreased"
            clean_name = name.replace("_", " ").title()
            reasons.append(f"{clean_name} ({impact} risk by {abs(score):.1f})")
        
        return "Top risk factors: " + ", ".join(reasons) + "."
