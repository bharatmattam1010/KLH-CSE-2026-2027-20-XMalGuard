import json
import os
import numpy as np
import pytest
from app.models.predict import MalwarePredictor


def _make_predictor_with_conformal(q_benign: float, q_malicious: float, alpha: float = 0.02):
    p = MalwarePredictor.__new__(MalwarePredictor)
    p.model = None
    p.scaler = None
    p.feature_names = []
    p.calibrator = None
    p.conformal_config = {
        "enabled": True,
        "method": "Class-Conditional (Mondrian) Split Conformal Prediction",
        "calibration_method": "isotonic",
        "alpha_benign": alpha,
        "alpha_malicious": alpha,
        "q_benign": q_benign,
        "q_malicious": q_malicious,
    }
    return p


def test_conformal_confident_benign():
    p = _make_predictor_with_conformal(q_benign=0.67, q_malicious=0.88)
    # p_mal=0.05 -> in benign (0.05 <= 0.67), NOT in malicious (0.95 <= 0.88 False)
    res = p.conformal_triage(0.05)
    assert res["prediction_set"] == ["benign"]
    assert res["triage_verdict"] == "BENIGN"
    assert res["triage_action"] == "Auto-Allow"
    assert res["is_uncertain"] is False


def test_conformal_confident_malicious():
    p = _make_predictor_with_conformal(q_benign=0.67, q_malicious=0.88)
    # p_mal=0.92 -> NOT in benign (0.92 <= 0.67 False), in malicious (0.08 <= 0.88 True)
    res = p.conformal_triage(0.92)
    assert res["prediction_set"] == ["malicious"]
    assert res["triage_verdict"] == "MALICIOUS"
    assert res["triage_action"] == "Auto-Quarantine"
    assert res["is_uncertain"] is False


def test_conformal_ambiguous_both_set_escalates():
    p = _make_predictor_with_conformal(q_benign=0.67, q_malicious=0.88)
    # p_mal=0.45 -> in benign (0.45 <= 0.67) AND in malicious (0.55 <= 0.88)
    res = p.conformal_triage(0.45)
    assert res["prediction_set"] == ["benign", "malicious"]
    assert res["triage_verdict"] == "UNCERTAIN"
    assert res["triage_action"] == "Escalate to Dynamic Sandbox"
    assert res["is_uncertain"] is True
    assert res["is_ood_empty"] is False


def test_conformal_empty_ood_set_escalates():
    # Tight thresholds where middle region satisfies neither class
    p = _make_predictor_with_conformal(q_benign=0.30, q_malicious=0.30)
    res = p.conformal_triage(0.50)
    assert res["prediction_set"] == []
    assert res["triage_verdict"] == "UNCERTAIN"
    assert res["triage_action"] == "Escalate to Dynamic Sandbox"
    assert res["is_uncertain"] is True
    assert res["is_ood_empty"] is True


def test_active_model_loads_conformal_config():
    models_dir = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "app", "models")
    )
    predictor = MalwarePredictor(
        os.path.join(models_dir, "final_model.joblib"),
        os.path.join(models_dir, "scaler.joblib"),
        os.path.join(models_dir, "feature_names.json"),
    )
    assert predictor.is_loaded()
    assert predictor.conformal_config is not None
    assert predictor.calibrator is not None
    dummy = {k: 0.0 for k in predictor.feature_names}
    out = predictor.predict(dummy)
    assert out["triage_verdict"] in ("BENIGN", "MALICIOUS", "UNCERTAIN")
    assert "raw_malicious_probability" in out
    assert "calibrated_probability" in out
    assert "conformal" in out and out["conformal"]["enabled"] is True
