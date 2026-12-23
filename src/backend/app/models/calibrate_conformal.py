"""Calibrate the active EMBER 2018 model and compute class-conditional (Mondrian)
split conformal prediction thresholds for uncertainty-aware 3-way triage:
  - {benign}             -> BENIGN    (Auto-Allow)
  - {malicious}          -> MALICIOUS (Auto-Quarantine)
  - {benign, malicious}  -> UNCERTAIN (Escalate to Dynamic Sandbox)
  - {}                   -> UNCERTAIN (OOD / Escalate to Dynamic Sandbox)

Strictly leak-free:
  - Reconstructs the exact 12,000-sample validation holdout unseen by final_model.joblib.
  - Splits that 12,000 into 6,000 for probability calibration (Sigmoid vs Isotonic)
    and 6,000 strictly separate samples for conformal quantile estimation.
  - Evaluates the final calibrated conformal predictor on the 20,000 official
    EMBER 2018 temporal test split (test_features.jsonl).
"""

import json
import math
import os
import sys
import time
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.calibration import _SigmoidCalibration
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import brier_score_loss
from sklearn.model_selection import train_test_split

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROJECT_DIR = os.path.abspath(os.path.join(BACKEND_DIR, "..", ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.models.train_ember_clean import (
    TEST_FILE,
    TEST_PER_CLASS,
    TRAIN_FILES,
    TRAIN_PER_CLASS,
    load_ember_split,
)

MODEL_DIRS = [
    os.path.join(BACKEND_DIR, "app", "models"),
    os.path.join(PROJECT_DIR, "models"),
]

ALPHA_GRID = [0.005, 0.01, 0.02, 0.03, 0.05, 0.10]
DEFAULT_ALPHA_BENIGN = 0.02
DEFAULT_ALPHA_MALICIOUS = 0.02


def compute_ece(y_true: np.ndarray, probs: np.ndarray, n_bins: int = 15) -> float:
    """Expected Calibration Error (lower is better)."""
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (probs >= lo) & (probs <= hi)
        else:
            mask = (probs >= lo) & (probs < hi)
        count = int(mask.sum())
        if count == 0:
            continue
        acc = float(y_true[mask].mean())
        conf = float(probs[mask].mean())
        ece += (count / n) * abs(acc - conf)
    return float(ece)


def conformal_quantile(scores: np.ndarray, alpha: float) -> float:
    """Finite-sample split conformal quantile ceil((n+1)*(1-alpha))/n."""
    n = len(scores)
    if n == 0:
        return 1.0
    sorted_scores = np.sort(scores)
    k = int(math.ceil((n + 1) * (1.0 - alpha)))
    k = max(1, min(k, n))
    return float(sorted_scores[k - 1])


def apply_calibrator(calibrator, method: str, raw_probs: np.ndarray) -> np.ndarray:
    if method == "uncalibrated" or calibrator is None:
        return np.clip(raw_probs, 0.0, 1.0)
    if method == "isotonic":
        return np.clip(calibrator.predict(raw_probs), 0.0, 1.0)
    # sigmoid (_SigmoidCalibration)
    return np.clip(calibrator.predict(raw_probs), 0.0, 1.0)


def evaluate_conformal(
    probs: np.ndarray,
    y_true: np.ndarray,
    q0: float,
    q1: float,
    alpha0: float,
    alpha1: float,
) -> dict:
    """Evaluate 3-way Mondrian conformal triage on a labeled dataset."""
    in_benign = probs <= q0
    in_malicious = (1.0 - probs) <= q1

    only_benign = in_benign & (~in_malicious)
    only_malicious = in_malicious & (~in_benign)
    both_or_empty = ~(only_benign | only_malicious)
    both_set = in_benign & in_malicious
    empty_set = (~in_benign) & (~in_malicious)

    n = len(y_true)
    decisive_mask = only_benign | only_malicious
    n_decisive = int(decisive_mask.sum())
    coverage = n_decisive / n if n else 0.0
    abstention_rate = 1.0 - coverage

    # Overall class-conditional coverage: P(y in C(x) | y = k)
    y0 = y_true == 0
    y1 = y_true == 1
    cov_benign = float(in_benign[y0].mean()) if y0.any() else 0.0
    cov_malicious = float(in_malicious[y1].mean()) if y1.any() else 0.0

    # Automated (decisive) confusion matrix
    auto_tn = int((only_benign & y0).sum())
    auto_fp = int((only_malicious & y0).sum())
    auto_fn = int((only_benign & y1).sum())
    auto_tp = int((only_malicious & y1).sum())

    auto_acc = (auto_tn + auto_tp) / n_decisive if n_decisive else 0.0
    auto_fpr = auto_fp / (auto_tn + auto_fp) if (auto_tn + auto_fp) else 0.0
    auto_fnr = auto_fn / (auto_tp + auto_fn) if (auto_tp + auto_fn) else 0.0
    # Effective FPR/FNR over ALL samples of that class (escalated samples are NOT false alarms)
    overall_auto_fpr = auto_fp / int(y0.sum()) if y0.any() else 0.0
    overall_auto_fnr = auto_fn / int(y1.sum()) if y1.any() else 0.0

    mean_set_size = float((in_benign.astype(int) + in_malicious.astype(int)).mean())

    return {
        "alpha_benign": alpha0,
        "alpha_malicious": alpha1,
        "q_benign": round(q0, 6),
        "q_malicious": round(q1, 6),
        "malicious_threshold_high": round(q0, 6),        # p > q0  -> MALICIOUS (if 1-p <= q1)
        "benign_threshold_low": round(1.0 - q1, 6),      # p < 1-q1 -> BENIGN (if p <= q0)
        "decisive_count": n_decisive,
        "uncertain_count": int(both_or_empty.sum()),
        "ambiguous_both_count": int(both_set.sum()),
        "empty_ood_count": int(empty_set.sum()),
        "automation_coverage": round(coverage, 5),
        "abstention_rate": round(abstention_rate, 5),
        "class_coverage_benign": round(cov_benign, 5),
        "class_coverage_malicious": round(cov_malicious, 5),
        "automated_accuracy": round(auto_acc, 5),
        "automated_fpr_decisive": round(auto_fpr, 5),
        "automated_fnr_decisive": round(auto_fnr, 5),
        "automated_fpr_overall": round(overall_auto_fpr, 5),
        "automated_fnr_overall": round(overall_auto_fnr, 5),
        "auto_confusion_matrix": [[auto_tn, auto_fp], [auto_fn, auto_tp]],
        "mean_set_size": round(mean_set_size, 5),
    }


def main():
    t_start = time.perf_counter()
    primary_dir = MODEL_DIRS[0]
    model_path = os.path.join(primary_dir, "final_model.joblib")
    scaler_path = os.path.join(primary_dir, "scaler.joblib")
    feat_path = os.path.join(primary_dir, "feature_names.json")

    model = joblib.load(model_path)
    scaler = joblib.load(scaler_path)
    with open(feat_path, "r", encoding="utf-8") as f:
        feature_names = json.load(f)

    print(f"Loaded active model: {type(model).__name__} ({len(feature_names)} features)")

    # Reconstruct exact same unseen 12,000 validation split used in train_ember_clean.py
    X_all, y_all = load_ember_split(TRAIN_FILES, TRAIN_PER_CLASS, feature_names, "TRAIN_SHARDS")
    _, X_val, _, y_val = train_test_split(
        X_all, y_all, test_size=0.2, random_state=42, stratify=y_all
    )
    X_test, y_test = load_ember_split([TEST_FILE], TEST_PER_CLASS, feature_names, "OFFICIAL_TEST")

    # Split unseen validation (12,000) into 6,000 prob-calibration + 6,000 conformal-calibration
    X_prob_cal, X_conf_cal, y_prob_cal, y_conf_cal = train_test_split(
        X_val, y_val, test_size=0.5, random_state=123, stratify=y_val
    )
    print(f"Splits -> prob_cal: {len(y_prob_cal):,}, conf_cal: {len(y_conf_cal):,}, official_test: {len(y_test):,}")

    raw_prob_cal = model.predict_proba(scaler.transform(X_prob_cal.values))[:, 1]
    raw_conf_cal = model.predict_proba(scaler.transform(X_conf_cal.values))[:, 1]
    raw_test = model.predict_proba(scaler.transform(X_test.values))[:, 1]

    # Compare calibration strategies strictly on conf_cal (never peeking at test!)
    calibrators = {
        "uncalibrated": None,
        "sigmoid": _SigmoidCalibration().fit(raw_prob_cal, y_prob_cal),
        "isotonic": IsotonicRegression(out_of_bounds="clip").fit(raw_prob_cal, y_prob_cal),
    }

    cal_metrics = {}
    for name, cal in calibrators.items():
        p_cc = apply_calibrator(cal, name, raw_conf_cal)
        p_te = apply_calibrator(cal, name, raw_test)
        cal_metrics[name] = {
            "conf_cal_brier": round(float(brier_score_loss(y_conf_cal, p_cc)), 6),
            "conf_cal_ece": round(compute_ece(y_conf_cal, p_cc), 6),
            "test_brier": round(float(brier_score_loss(y_test, p_te)), 6),
            "test_ece": round(compute_ece(y_test, p_te), 6),
        }
        print(
            f"[Calibration:{name:12s}] conf_cal Brier={cal_metrics[name]['conf_cal_brier']:.5f} "
            f"ECE={cal_metrics[name]['conf_cal_ece']:.5f} | "
            f"test Brier={cal_metrics[name]['test_brier']:.5f} ECE={cal_metrics[name]['test_ece']:.5f}"
        )

    # Select best calibrator by lowest Brier score on held-out conf_cal
    best_cal_name = min(cal_metrics.keys(), key=lambda k: cal_metrics[k]["conf_cal_brier"])
    best_cal = calibrators[best_cal_name]
    print(f"Selected calibrator (lowest conf_cal Brier): {best_cal_name}")

    p_conf_cal = apply_calibrator(best_cal, best_cal_name, raw_conf_cal)
    p_test = apply_calibrator(best_cal, best_cal_name, raw_test)

    # Compute baseline binary metrics at tau = 0.50 (raw vs calibrated)
    bin_pred = (raw_test >= 0.5).astype(int)
    b_y0 = y_test == 0
    b_y1 = y_test == 1
    baseline_binary = {
        "threshold": 0.5,
        "accuracy": round(float((bin_pred == y_test).mean()), 5),
        "fpr": round(float((bin_pred[b_y0] == 1).mean()), 5),
        "fnr": round(float((bin_pred[b_y1] == 0).mean()), 5),
        "coverage": 1.0,
    }
    print(
        f"\n[Baseline Binary @0.50] acc={baseline_binary['accuracy']:.4f} "
        f"fpr={baseline_binary['fpr']:.4f} fnr={baseline_binary['fnr']:.4f} coverage=100%"
    )

    # Mondrian class-conditional nonconformity scores on held-out conf_cal
    scores_benign = p_conf_cal[y_conf_cal == 0]
    scores_malicious = 1.0 - p_conf_cal[y_conf_cal == 1]

    print("\n--- Conformal Alpha Sweep (Official EMBER 2018 Temporal Test, N=20,000) ---")
    sweep = []
    for alpha in ALPHA_GRID:
        q0 = conformal_quantile(scores_benign, alpha)
        q1 = conformal_quantile(scores_malicious, alpha)
        res = evaluate_conformal(p_test, y_test, q0, q1, alpha, alpha)
        sweep.append(res)
        print(
            f"  alpha={alpha:5.3f} | q0={q0:.4f} q1={q1:.4f} | "
            f"cov={res['automation_coverage']*100:5.1f}% abs={res['abstention_rate']*100:4.1f}% | "
            f"auto_acc={res['automated_accuracy']*100:5.2f}% "
            f"auto_FPR(all)={res['automated_fpr_overall']*100:4.2f}% "
            f"auto_FNR(all)={res['automated_fnr_overall']*100:4.2f}%"
        )

    # Compute default operating point thresholds (α_benign, α_malicious)
    q0_def = conformal_quantile(scores_benign, DEFAULT_ALPHA_BENIGN)
    q1_def = conformal_quantile(scores_malicious, DEFAULT_ALPHA_MALICIOUS)
    def_val_eval = evaluate_conformal(
        p_conf_cal, y_conf_cal, q0_def, q1_def, DEFAULT_ALPHA_BENIGN, DEFAULT_ALPHA_MALICIOUS
    )
    def_test_eval = evaluate_conformal(
        p_test, y_test, q0_def, q1_def, DEFAULT_ALPHA_BENIGN, DEFAULT_ALPHA_MALICIOUS
    )

    # Also store sorted calibration score quantiles (compact 201-point grid) for exact runtime p-value display
    grid_probs = np.linspace(0.0, 1.0, 201)
    n0 = len(scores_benign)
    n1 = len(scores_malicious)
    sorted_s0 = np.sort(scores_benign)
    sorted_s1 = np.sort(scores_malicious)
    # Conformal p-value(y=k | x) = (1 + #{s_k >= s_k(x)}) / (n_k + 1)
    pval_benign_grid = [
        round(float((1 + np.sum(sorted_s0 >= s)) / (n0 + 1)), 5) for s in grid_probs
    ]
    pval_malicious_grid = [
        round(float((1 + np.sum(sorted_s1 >= (1.0 - s))) / (n1 + 1)), 5) for s in grid_probs
    ]

    conformal_config = {
        "enabled": True,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": "Class-Conditional (Mondrian) Split Conformal Prediction",
        "calibration_method": best_cal_name,
        "calibration_split_sizes": {
            "probability_calibration": int(len(y_prob_cal)),
            "conformal_calibration": int(len(y_conf_cal)),
            "conformal_benign_n": int(n0),
            "conformal_malicious_n": int(n1),
            "official_temporal_test": int(len(y_test)),
        },
        "alpha_benign": DEFAULT_ALPHA_BENIGN,
        "alpha_malicious": DEFAULT_ALPHA_MALICIOUS,
        "q_benign": round(q0_def, 6),
        "q_malicious": round(q1_def, 6),
        "calibration_comparison": cal_metrics,
        "baseline_binary_test": baseline_binary,
        "default_calibration_eval": def_val_eval,
        "default_test_eval": def_test_eval,
        "alpha_sweep_test": sweep,
        "pvalue_lookup": {
            "prob_grid_step": 0.005,
            "benign": pval_benign_grid,
            "malicious": pval_malicious_grid,
        },
    }

    # Persist artifacts identically to BOTH model dirs
    for d in MODEL_DIRS:
        os.makedirs(d, exist_ok=True)
        cal_out = os.path.join(d, "calibrator.joblib")
        if best_cal is not None:
            joblib.dump(best_cal, cal_out, compress=3)
        elif os.path.exists(cal_out):
            os.remove(cal_out)

        with open(os.path.join(d, "conformal_config.json"), "w", encoding="utf-8") as f:
            json.dump(conformal_config, f, indent=2)

        meta_path = os.path.join(d, "training_metadata.json")
        if os.path.exists(meta_path):
            with open(meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
            # Store summary without the 402-element p-value lookup arrays
            meta["conformal_evaluation"] = {
                k: v for k, v in conformal_config.items() if k != "pvalue_lookup"
            }
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump(meta, f, indent=2)

        print(f"Saved calibrator + conformal_config.json + updated metadata in: {d}")

    print(f"\nCompleted in {time.perf_counter() - t_start:.1f}s")
    print(f"DEFAULT (alpha={DEFAULT_ALPHA_BENIGN}):")
    print(f"  Coverage: {def_test_eval['automation_coverage']*100:.2f}% | Escalated to Sandbox: {def_test_eval['abstention_rate']*100:.2f}%")
    print(f"  Automated Accuracy: {def_test_eval['automated_accuracy']*100:.2f}%")
    print(f"  Overall Automated FPR: {def_test_eval['automated_fpr_overall']*100:.2f}% (vs baseline {baseline_binary['fpr']*100:.2f}%)")
    print(f"  Overall Automated FNR: {def_test_eval['automated_fnr_overall']*100:.2f}% (vs baseline {baseline_binary['fnr']*100:.2f}%)")


if __name__ == "__main__":
    main()
