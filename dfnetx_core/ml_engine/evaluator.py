"""
dfnetx_core/ml_engine/evaluator.py
Model Evaluator calculating validation and verification metrics.
"""
import numpy as np
import logging

logger = logging.getLogger("dfnetx.ml.evaluator")

class ModelEvaluator:
    @staticmethod
    def evaluate_model(model_state: dict, val_samples: list) -> dict:
        """
        Evaluates a model state on a list of validation samples:
        val_samples: list of dicts with keys {"x_vec", "y_category", "y_risk", "current_stage", "next_stage"}
        Returns a metrics dict.
        """
        if not val_samples:
            return {
                "accuracy": 1.0, 
                "risk_rmse": 0.0,
                "macro_precision": 1.0,
                "macro_recall": 1.0,
                "macro_f1": 1.0,
                "fpr": 0.0,
                "fnr": 0.0,
                "risk_mae": 0.0,
                "risk_r2": 1.0,
                "risk_tier_accuracy": 1.0,
                "prediction_top1": 1.0,
                "samples_evaluated": 0
            }

        classifier = model_state.get("threat_classifier")
        scorer = model_state.get("risk_scorer")
        predictor = model_state.get("attack_predictor")

        # 1. Threat Classifier Metrics
        y_true_cat = []
        y_pred_cat = []
        y_pred_probs = []

        # 2. Risk Scorer Metrics
        y_true_risk = []
        y_pred_risk = []

        # 3. Transition Predictor Metrics
        y_true_stage = []
        y_pred_stage = []

        for sample in val_samples:
            x = np.array(sample["x_vec"], dtype=np.float32)
            
            y_cat = sample.get("y_category")
            if classifier and y_cat is not None:
                pred_cat, pred_prob = classifier.predict(x)
                y_true_cat.append(y_cat)
                y_pred_cat.append(pred_cat)
                y_pred_probs.append(pred_prob)

            y_risk = sample.get("y_risk")
            if scorer and y_risk is not None:
                pred_risk = scorer.predict(x)
                y_true_risk.append(float(y_risk))
                y_pred_risk.append(float(pred_risk))

            curr_stage = sample.get("current_stage")
            next_stage = sample.get("next_stage")
            if predictor and curr_stage and next_stage:
                pred_next, _ = predictor.predict_next_stage(curr_stage)
                y_true_stage.append(str(next_stage))
                y_pred_stage.append(pred_next)

        # --- Calculations ---
        metrics = {
            "samples_evaluated": len(val_samples)
        }

        # Classification Metrics
        if y_true_cat:
            unique_classes = list(set(y_true_cat + y_pred_cat))
            tp_total = 0
            fp_total = 0
            fn_total = 0
            tn_total = 0
            
            precision_list = []
            recall_list = []
            f1_list = []

            for cls in unique_classes:
                tp = sum(1 for t, p in zip(y_true_cat, y_pred_cat) if t == cls and p == cls)
                fp = sum(1 for t, p in zip(y_true_cat, y_pred_cat) if t != cls and p == cls)
                fn = sum(1 for t, p in zip(y_true_cat, y_pred_cat) if t == cls and p != cls)
                tn = sum(1 for t, p in zip(y_true_cat, y_pred_cat) if t != cls and p != cls)

                tp_total += tp
                fp_total += fp
                fn_total += fn
                tn_total += tn

                p = float(tp) / (tp + fp) if (tp + fp) > 0 else 1.0
                r = float(tp) / (tp + fn) if (tp + fn) > 0 else 1.0
                f1 = 2 * (p * r) / (p + r) if (p + r) > 0 else 1.0
                
                precision_list.append(p)
                recall_list.append(r)
                f1_list.append(f1)

            metrics["accuracy"] = float(round(sum(1 for t, p in zip(y_true_cat, y_pred_cat) if t == p) / len(y_true_cat), 4))
            metrics["macro_precision"] = float(round(np.mean(precision_list), 4))
            metrics["macro_recall"] = float(round(np.mean(recall_list), 4))
            metrics["macro_f1"] = float(round(np.mean(f1_list), 4))
            metrics["fpr"] = float(round(fp_total / (fp_total + tn_total) if (fp_total + tn_total) > 0 else 0.0, 4))
            metrics["fnr"] = float(round(fn_total / (fn_total + tp_total) if (fn_total + tp_total) > 0 else 0.0, 4))
        else:
            metrics["accuracy"] = 1.0
            metrics["macro_f1"] = 1.0

        # Regression Metrics
        if y_true_risk:
            errors = np.array(y_pred_risk) - np.array(y_true_risk)
            metrics["risk_rmse"] = float(round(np.sqrt(np.mean(errors ** 2)), 4))
            metrics["risk_mae"] = float(round(np.mean(np.abs(errors)), 4))
            
            # R2 Score calculation
            y_mean = np.mean(y_true_risk)
            ss_res = np.sum(errors ** 2)
            ss_tot = np.sum((np.array(y_true_risk) - y_mean) ** 2)
            metrics["risk_r2"] = float(round(1.0 - (ss_res / ss_tot) if ss_tot > 0 else 1.0, 4))

            # Severity tier mapping: [0, 25, 45, 65, 85, 100] -> [info, low, med, high, crit]
            def get_tier(score):
                if score <= 25: return 0
                if score <= 45: return 1
                if score <= 65: return 2
                if score <= 85: return 3
                return 4

            correct_tiers = sum(1 for t, p in zip(y_true_risk, y_pred_risk) if get_tier(t) == get_tier(p))
            metrics["risk_tier_accuracy"] = float(round(correct_tiers / len(y_true_risk), 4))
        else:
            metrics["risk_rmse"] = 0.0

        # Transition Predictor Metrics
        if y_true_stage:
            correct_preds = sum(1 for t, p in zip(y_true_stage, y_pred_stage) if t == p)
            metrics["prediction_top1"] = float(round(correct_preds / len(y_true_stage), 4))

        return metrics

