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
            if idx >= len(x_vec):
                break
            val = float(x_vec[idx])
            # Weights could be 1D vector matching features length
            w = float(weights[idx]) if idx < len(weights) else 0.0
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

    @staticmethod
    def generate_full_explanation(
        x_vec: np.ndarray,
        weights: np.ndarray,
        feature_names: list,
        model_version: str,
        latency_ms: float,
        predicted_class: str,
        probability: float,
        confidence: float
    ) -> dict:
        """
        Generates dual-representation (Analyst + Machine readable) explainability payload.
        """
        # 1. Compute attributions
        contributions = ExplainabilityEngine.explain_risk(x_vec, weights, feature_names)
        
        # 2. Sort contributions to extract top positive and negative factors
        sorted_contrib = sorted(contributions.items(), key=lambda x: x[1], reverse=True)
        
        evidence_chain = []
        mitigating_factors = []
        
        for name, score in sorted_contrib:
            clean_name = name.replace("_", " ").title()
            if score > 0.05:
                evidence_chain.append(f"{clean_name} contributed positively to the threat threat score (attribution: +{score:.3f}).")
            elif score < -0.05:
                mitigating_factors.append(f"{clean_name} reduced the threat score (attribution: {score:.3f}).")
                
        if not evidence_chain:
            evidence_chain.append("Classification relies primarily on default baseline features.")
            
        return {
            "model_version": model_version,
            "inference_timestamp": "", # Will be filled by caller
            "inference_latency_ms": float(round(latency_ms, 2)),
            "decision_path": "FeaturePipeline -> unit_normalize -> Classifier_Inference",
            "prediction": {
                "predicted_class": predicted_class,
                "probability": float(round(probability, 4)),
                "calibrated_confidence": float(round(confidence, 4))
            },
            "feature_contributions": contributions,
            "analyst_explanation": {
                "summary": f"Threat classified as {predicted_class} with {confidence*100:.1f}% calibrated confidence.",
                "evidence_chain": evidence_chain,
                "mitigating_factors": mitigating_factors
            },
            "machine_readable": {
                "feature_names": list(contributions.keys()),
                "feature_values": [float(x_vec[feature_names.index(k)]) for k in contributions.keys()],
                "shapley_values": list(contributions.values())
            }
        }

