import os
import json
import logging
from typing import Optional
import joblib
import numpy as np

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')


class MalwarePredictor:
    """Service class for calibrated malware prediction with conformal 3-way triage."""

    def __init__(
        self,
        model_path: str,
        scaler_path: str,
        feature_names_path: str,
        calibrator_path: Optional[str] = None,
        conformal_config_path: Optional[str] = None,
    ):
        self.model = None
        self.scaler = None
        self.feature_names = []
        self.calibrator = None
        self.conformal_config = None
        self._load_artifacts(
            model_path,
            scaler_path,
            feature_names_path,
            calibrator_path,
            conformal_config_path,
        )

    def _load_artifacts(
        self,
        model_path: str,
        scaler_path: str,
        feature_names_path: str,
        calibrator_path: Optional[str] = None,
        conformal_config_path: Optional[str] = None,
    ):
        try:
            if not all(os.path.exists(p) for p in [model_path, scaler_path, feature_names_path]):
                logging.warning("Prediction artifacts not found. Model not loaded.")
                return

            self.model = joblib.load(model_path)
            self.scaler = joblib.load(scaler_path)

            with open(feature_names_path, 'r', encoding='utf-8') as f:
                self.feature_names = json.load(f)

            # Auto-discover optional calibration & conformal artifacts next to model_path
            model_dir = os.path.dirname(os.path.abspath(model_path))
            cal_path = calibrator_path or os.path.join(model_dir, "calibrator.joblib")
            conf_path = conformal_config_path or os.path.join(model_dir, "conformal_config.json")

            if os.path.exists(conf_path):
                try:
                    with open(conf_path, 'r', encoding='utf-8') as f:
                        self.conformal_config = json.load(f)
                    logging.info(
                        "Conformal config loaded (method=%s, alpha_b=%.3f, alpha_m=%.3f).",
                        self.conformal_config.get("calibration_method"),
                        self.conformal_config.get("alpha_benign", 0.0),
                        self.conformal_config.get("alpha_malicious", 0.0),
                    )
                except Exception as e:
                    logging.warning(f"Failed to load conformal config: {e}")
                    self.conformal_config = None

            if os.path.exists(cal_path):
                try:
                    self.calibrator = joblib.load(cal_path)
                    logging.info("Probability calibrator loaded successfully.")
                except Exception as e:
                    logging.warning(f"Failed to load calibrator: {e}")
                    self.calibrator = None

            logging.info("Malware predictor loaded successfully.")
        except Exception as e:
            logging.error(f"Failed to load models: {e}")

    def is_loaded(self) -> bool:
        """Check if the model and scaler are loaded and ready."""
        return self.model is not None and self.scaler is not None and len(self.feature_names) > 0

    def _calibrate(self, raw_prob_malicious: float) -> float:
        if self.calibrator is None:
            return float(np.clip(raw_prob_malicious, 0.0, 1.0))
        try:
            cal = self.calibrator.predict(np.array([raw_prob_malicious], dtype=np.float64))[0]
            return float(np.clip(cal, 0.0, 1.0))
        except Exception as e:
            logging.warning(f"Calibration failed, using raw probability: {e}")
            return float(np.clip(raw_prob_malicious, 0.0, 1.0))

    def _lookup_pvalues(self, prob_malicious: float) -> tuple[Optional[float], Optional[float]]:
        if not self.conformal_config:
            return None, None
        lookup = self.conformal_config.get("pvalue_lookup")
        if not lookup:
            return None, None
        step = float(lookup.get("prob_grid_step", 0.005))
        b_grid = lookup.get("benign") or []
        m_grid = lookup.get("malicious") or []
        if not b_grid or not m_grid:
            return None, None
        idx = int(round(float(np.clip(prob_malicious, 0.0, 1.0)) / step))
        idx = max(0, min(idx, min(len(b_grid), len(m_grid)) - 1))
        return float(b_grid[idx]), float(m_grid[idx])

    def conformal_triage(self, prob_malicious: float) -> Optional[dict]:
        """Compute Mondrian class-conditional conformal prediction set and 3-way triage."""
        cfg = self.conformal_config
        if not cfg or not cfg.get("enabled", True):
            return None

        q_b = float(cfg.get("q_benign", 1.0))
        q_m = float(cfg.get("q_malicious", 1.0))
        alpha_b = float(cfg.get("alpha_benign", 0.02))
        alpha_m = float(cfg.get("alpha_malicious", 0.02))

        in_benign = prob_malicious <= q_b
        in_malicious = (1.0 - prob_malicious) <= q_m

        pred_set = []
        if in_benign:
            pred_set.append("benign")
        if in_malicious:
            pred_set.append("malicious")

        if pred_set == ["benign"]:
            verdict = "BENIGN"
            action = "Auto-Allow"
            is_uncertain = False
        elif pred_set == ["malicious"]:
            verdict = "MALICIOUS"
            action = "Auto-Quarantine"
            is_uncertain = False
        else:
            verdict = "UNCERTAIN"
            action = "Escalate to Dynamic Sandbox"
            is_uncertain = True

        pval_b, pval_m = self._lookup_pvalues(prob_malicious)
        return {
            "enabled": True,
            "method": cfg.get("method", "Class-Conditional (Mondrian) Split Conformal Prediction"),
            "calibration_method": cfg.get("calibration_method", "uncalibrated"),
            "alpha_benign": alpha_b,
            "alpha_malicious": alpha_m,
            "q_benign": q_b,
            "q_malicious": q_m,
            "prediction_set": pred_set,
            "set_size": len(pred_set),
            "triage_verdict": verdict,
            "triage_action": action,
            "is_uncertain": is_uncertain,
            "is_ood_empty": len(pred_set) == 0,
            "p_value_benign": pval_b,
            "p_value_malicious": pval_m,
        }

    def predict(self, features: dict) -> dict:
        """
        Predict benign / malicious / uncertain (conformal triage) from PE features.
        Missing features are filled with 0.0.
        """
        if not self.is_loaded():
            raise RuntimeError("Model is not loaded.")

        ordered_features = [features.get(feat, 0.0) for feat in self.feature_names]
        X = np.array(ordered_features, dtype=np.float64).reshape(1, -1)
        X_scaled = self.scaler.transform(X)

        pred = int(self.model.predict(X_scaled)[0])

        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(X_scaled)[0]
            raw_prob_benign = float(probs[0])
            raw_prob_malicious = float(probs[1])
        else:
            raw_prob_benign = 1.0 if pred == 0 else 0.0
            raw_prob_malicious = 1.0 if pred == 1 else 0.0

        cal_prob_malicious = self._calibrate(raw_prob_malicious)
        cal_prob_benign = 1.0 - cal_prob_malicious

        conformal = self.conformal_triage(cal_prob_malicious)
        if conformal is not None:
            triage_verdict = conformal["triage_verdict"]
            triage_action = conformal["triage_action"]
            is_uncertain = conformal["is_uncertain"]
            prediction_set = conformal["prediction_set"]
            if triage_verdict == "MALICIOUS":
                is_malicious = True
                label = "malicious"
                confidence = cal_prob_malicious
            elif triage_verdict == "BENIGN":
                is_malicious = False
                label = "benign"
                confidence = cal_prob_benign
            else:
                is_malicious = False
                label = "uncertain"
                confidence = max(cal_prob_malicious, cal_prob_benign)
        else:
            is_malicious = bool(pred == 1)
            label = "malicious" if is_malicious else "benign"
            confidence = cal_prob_malicious if is_malicious else cal_prob_benign
            triage_verdict = label.upper()
            triage_action = "Auto-Quarantine" if is_malicious else "Auto-Allow"
            is_uncertain = False
            prediction_set = [label]

        return {
            "prediction": label,
            "is_malicious": is_malicious,
            "is_uncertain": is_uncertain,
            "triage_verdict": triage_verdict,
            "triage_action": triage_action,
            "prediction_set": prediction_set,
            "confidence": float(confidence),
            "malicious_probability": float(cal_prob_malicious),
            "benign_probability": float(cal_prob_benign),
            "raw_malicious_probability": float(raw_prob_malicious),
            "raw_benign_probability": float(raw_prob_benign),
            "calibrated_probability": float(cal_prob_malicious),
            "probabilities": {
                "malicious": float(cal_prob_malicious),
                "benign": float(cal_prob_benign),
            },
            "conformal": conformal,
        }
