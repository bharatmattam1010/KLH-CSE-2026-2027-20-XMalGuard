"""Clean, leak-free training & evaluation pipeline using local EMBER 2018 JSONL files.

Trains LogisticRegression, RandomForestClassifier, HistGradientBoostingClassifier,
and XGBClassifier on balanced samples drawn from train_features_0..5.jsonl, validates
on a held-out validation split, and evaluates on the official temporal test split
(test_features.jsonl). Saves the selected best model + scaler + feature_names +
honest training_metadata.json to BOTH src/backend/app/models/ and root models/.
"""

import json
import os
import sys
import time
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

# Ensure backend root is importable
BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROJECT_DIR = os.path.abspath(os.path.join(BACKEND_DIR, "..", ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.features.pe_extractor import PEFeatureExtractor
from app.models.ember_mapper import map_ember_record
from app.models.model_selection import select_best_model

EMBER_DIR = os.path.join(PROJECT_DIR, "EMBER2018_Dataset", "ember2018")
TRAIN_FILES = [os.path.join(EMBER_DIR, f"train_features_{i}.jsonl") for i in range(6)]
TEST_FILE = os.path.join(EMBER_DIR, "test_features.jsonl")

# Balanced sample budgets (real EMBER 2018 PE samples)
TRAIN_PER_CLASS = 30000  # 60,000 total (split into 48k train + 12k val)
TEST_PER_CLASS = 10000   # 20,000 official temporal holdout test samples


def load_ember_split(paths, per_class: int, feature_names: list, split_name: str):
    """Stream balanced labeled records (0/1) across one or more EMBER JSONL shards."""
    t0 = time.perf_counter()
    rows = []
    labels = []
    counts = {0: 0, 1: 0}
    shard_quota = max(1, per_class // len(paths))

    for idx, path in enumerate(paths):
        if not os.path.exists(path):
            print(f"[{split_name}] Skipping missing shard: {path}")
            continue
        is_last = idx == len(paths) - 1
        target_0 = per_class if is_last else min(per_class, counts[0] + shard_quota)
        target_1 = per_class if is_last else min(per_class, counts[1] + shard_quota)

        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if counts[0] >= target_0 and counts[1] >= target_1:
                    break
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                lbl = obj.get("label", -1)
                if lbl not in (0, 1):
                    continue
                if lbl == 0 and counts[0] >= target_0:
                    continue
                if lbl == 1 and counts[1] >= target_1:
                    continue

                feat_dict = map_ember_record(obj)
                rows.append([feat_dict.get(name, 0.0) for name in feature_names])
                labels.append(int(lbl))
                counts[lbl] += 1

        print(f"[{split_name}] After {os.path.basename(path)}: benign={counts[0]}, malicious={counts[1]}")
        if counts[0] >= per_class and counts[1] >= per_class:
            break

    elapsed = time.perf_counter() - t0
    X = pd.DataFrame(rows, columns=feature_names, dtype=np.float64).replace([np.inf, -np.inf], 0.0).fillna(0.0)
    y = np.array(labels, dtype=np.int64)
    print(f"[{split_name}] Loaded {len(y):,} real EMBER samples in {elapsed:.1f}s (class counts: {counts})")
    return X, y


def eval_metrics(model, X_scaled, y_true, split_name: str):
    t0 = time.perf_counter()
    y_pred = model.predict(X_scaled)
    latency_ms = ((time.perf_counter() - t0) / max(len(y_true), 1)) * 1000.0
    y_prob = model.predict_proba(X_scaled)[:, 1] if hasattr(model, "predict_proba") else y_pred.astype(float)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        "split": split_name,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_prob)),
        "pr_auc": float(average_precision_score(y_true, y_prob)),
        "fpr": float(fpr),
        "fnr": float(fnr),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "avg_inference_ms_per_sample": float(latency_ms),
    }


def main():
    feature_names = PEFeatureExtractor.get_ml_feature_names()
    print(f"Using {len(feature_names)} leak-free features from real EMBER 2018 JSONL.")

    X_all, y_all = load_ember_split(TRAIN_FILES, TRAIN_PER_CLASS, feature_names, "TRAIN_SHARDS")
    X_test, y_test = load_ember_split([TEST_FILE], TEST_PER_CLASS, feature_names, "OFFICIAL_TEST")

    X_train, X_val, y_train, y_val = train_test_split(
        X_all, y_all, test_size=0.2, random_state=42, stratify=y_all
    )
    print(f"Split sizes -> train: {len(y_train):,}, val: {len(y_val):,}, official test: {len(y_test):,}")

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train.values)
    X_val_scaled = scaler.transform(X_val.values)
    X_test_scaled = scaler.transform(X_test.values)

    models = {
        "LogisticRegression": LogisticRegression(max_iter=1000, random_state=42),
        "RandomForestClassifier": RandomForestClassifier(
            n_estimators=200, max_depth=20, min_samples_leaf=2, random_state=42, n_jobs=-1
        ),
        "HistGradientBoostingClassifier": HistGradientBoostingClassifier(
            max_iter=300, max_depth=8, learning_rate=0.06, random_state=42
        ),
        "XGBClassifier": XGBClassifier(
            n_estimators=300,
            max_depth=6,
            learning_rate=0.08,
            subsample=0.85,
            colsample_bytree=0.85,
            eval_metric="logloss",
            random_state=42,
            n_jobs=-1,
        ),
    }

    val_results = {}
    test_results = {}
    trained = {}

    for name, model in models.items():
        print(f"\n--- Training {name} ---")
        t0 = time.perf_counter()
        model.fit(X_train_scaled, y_train)
        train_sec = time.perf_counter() - t0
        vr = eval_metrics(model, X_val_scaled, y_val, "val")
        tr = eval_metrics(model, X_test_scaled, y_test, "test")
        vr["train_seconds"] = round(train_sec, 2)
        tr["train_seconds"] = round(train_sec, 2)
        val_results[name] = vr
        test_results[name] = tr
        trained[name] = model
        print(
            f"  VAL  -> acc={vr['accuracy']:.4f} f1={vr['f1']:.4f} prec={vr['precision']:.4f} "
            f"rec={vr['recall']:.4f} auc={vr['roc_auc']:.4f} fpr={vr['fpr']:.4f}"
        )
        print(
            f"  TEST -> acc={tr['accuracy']:.4f} f1={tr['f1']:.4f} prec={tr['precision']:.4f} "
            f"rec={tr['recall']:.4f} auc={tr['roc_auc']:.4f} fpr={tr['fpr']:.4f} cm={tr['confusion_matrix']}"
        )

    best_name, best_val = select_best_model(val_results)
    best_model = trained[best_name]
    best_test = test_results[best_name]
    print(f"\nSelected Best Model (by val F1 -> ROC-AUC -> lowest FPR): {best_name}")
    print(f"Official EMBER 2018 Test Metrics: {json.dumps(best_test, indent=2)}")

    # Print top 10 feature importances if available
    top_features = []
    if hasattr(best_model, "feature_importances_"):
        pairs = sorted(zip(feature_names, best_model.feature_importances_), key=lambda x: x[1], reverse=True)
        top_features = [{"feature": k, "importance": round(float(v), 5)} for k, v in pairs[:15]]
        print("\nTop 10 feature importances:")
        for item in top_features[:10]:
            print(f"  {item['feature']:30s} {item['importance']:.5f}")

    # Save identical artifacts + honest metadata to BOTH backend and root models/
    metadata = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dataset": "EMBER 2018 (local train_features_0..5.jsonl + official test_features.jsonl)",
        "leak_free": True,
        "notes": (
            "suspicious_import_count and import flags derived strictly from actual PE import API names; "
            "suspicious_string_count set to 0.0 during EMBER JSONL training (no label leakage); "
            "file_entropy computed from EMBER 256-bin byte histogram; high_entropy_sections threshold > 6.5."
        ),
        "selected_model": best_name,
        "model_type": type(best_model).__name__,
        "train_size": int(len(y_train)),
        "val_size": int(len(y_val)),
        "test_size": int(len(y_test)),
        "feature_count": len(feature_names),
        "selected_val_metrics": best_val,
        "selected_test_metrics": best_test,
        "validation_performances": val_results,
        "test_performances": test_results,
        "top_feature_importances": top_features,
    }

    target_dirs = [
        os.path.join(BACKEND_DIR, "app", "models"),
        os.path.join(PROJECT_DIR, "models"),
    ]
    for d in target_dirs:
        os.makedirs(d, exist_ok=True)
        joblib.dump(best_model, os.path.join(d, "final_model.joblib"), compress=3)
        joblib.dump(scaler, os.path.join(d, "scaler.joblib"))
        with open(os.path.join(d, "feature_names.json"), "w", encoding="utf-8") as f:
            json.dump(feature_names, f, indent=2)
        with open(os.path.join(d, "training_metadata.json"), "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)
        print(f"Saved synced model artifacts + metadata to: {d}")

    # Also save candidate models to root models/
    root_models_dir = os.path.join(PROJECT_DIR, "models")
    for name, mdl in trained.items():
        joblib.dump(mdl, os.path.join(root_models_dir, f"{name}.joblib"), compress=3)
    print("Saved all baseline models to root models/.")


if __name__ == "__main__":
    main()
