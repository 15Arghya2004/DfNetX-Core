"""
dfnetx_core/ml_engine/evaluator.py
Model Evaluator calculating verification metrics on evaluation splits.
"""
import numpy as np

class ModelEvaluator:
    @staticmethod
    def evaluate_model(model_state: dict, val_samples: list) -> dict:
        """
        Evaluates a model state on a list of validation samples:
        val_samples: list of dicts with keys {"x_vec", "y_category", "y_risk"}
        Returns a metrics dict.
        """
        if not val_samples:
            return {"accuracy": 1.0, "risk_rmse": 0.0}

        classifier = model_state.get("threat_classifier")
        scorer = model_state.get("risk_scorer")

        correct_class = 0
        risk_errors_sq = []

        for sample in val_samples:
            x = sample["x_vec"]
            y_cat = sample.get("y_category")
            y_risk = sample.get("y_risk")

            if classifier and y_cat is not None:
                pred_cat, _ = classifier.predict(x)
                if pred_cat == y_cat:
                    correct_class += 1

            if scorer and y_risk is not None:
                pred_risk = scorer.predict(x)
                risk_errors_sq.append((pred_risk - y_risk) ** 2)

        accuracy = float(correct_class) / float(len(val_samples)) if val_samples else 1.0
        rmse = float(np.sqrt(np.mean(risk_errors_sq))) if risk_errors_sq else 0.0

        return {
            "accuracy": float(round(accuracy, 4)),
            "risk_rmse": float(round(rmse, 4)),
            "samples_evaluated": len(val_samples)
        }
