# DfNetX Machine Learning Engine (ml_engine)

Subsystem for continuous threat classification, statistical anomaly alerts, predictive attack chain stages forecasting, and SHAP-based linear risk explanations.

## Directory Structure
* `engine.py`: Core orchestrator routing events and coordinating updates.
* `inference.py`: Run risk regression, multi-class categorizations, and predictions.
* `online_learning.py`: Asynchronous weight parameters updates via SGD daemon worker.
* `feature_store.py`: Local entity variables caching.
* `model_registry.py`: Model checkpoint status registry DB.
* `tests/`: Automated unit verification tests.

## Mathematical Algorithms
1. **Threat Classifier**: Online multiclass logistic regression using cross-entropy loss trained via Stochastic Gradient Descent.
2. **Risk Scorer**: Online Ridge Regression with $L_2$ parameters constraints.
3. **Anomaly Detector**: Welford's online running standard deviation and category rarity checks.
4. **Attack Stage Predictor**: Online Markov Chain stage state transition counters.
