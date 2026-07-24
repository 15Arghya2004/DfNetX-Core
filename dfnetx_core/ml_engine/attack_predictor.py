"""
dfnetx_core/ml_engine/attack_predictor.py
Online Markov Chain Attack Path Predictor tracking MITRE stage transition probabilities.
"""
import logging
from dfnetx_core.ml_engine.config import MITRE_TACTICS

logger = logging.getLogger("dfnetx.ml.attack_predictor")

class OnlineAttackPredictor:
    def __init__(self):
        self.transitions = {}
        self.totals = {}

    def update_transition(self, current_stage: str, next_stage: str):
        """Records a transitions step in the attacker path."""
        if not current_stage or not next_stage:
            return
            
        current_stage = str(current_stage)
        next_stage = str(next_stage)

        if current_stage not in self.transitions:
            self.transitions[current_stage] = {}
            self.totals[current_stage] = 0

        self.transitions[current_stage][next_stage] = self.transitions[current_stage].get(next_stage, 0) + 1
        self.totals[current_stage] += 1

    def predict_next_stage(self, current_stage: str) -> tuple:
        """
        Predict the most likely next MITRE tactic stage.
        Returns tuple: (predicted_next_stage, transition_probability).
        """
        current_stage = str(current_stage)
        if current_stage not in self.totals or self.totals[current_stage] == 0:
            return "Unknown", 0.0

        total = self.totals[current_stage]
        row = self.transitions[current_stage]
        
        best_stage = "Unknown"
        max_count = 0
        for stage, count in row.items():
            if count > max_count:
                max_count = count
                best_stage = stage

        prob = float(max_count) / float(total)
        return best_stage, prob
