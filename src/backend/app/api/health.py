import json
import os
import logging
from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text

from ..database import get_db

logger = logging.getLogger(__name__)

router = APIRouter(tags=["System"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    """
    System health check endpoint.
    """
    db_status = "connected"
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        logger.error(f"Database health check failed: {e}")
        db_status = "disconnected"

    model_loaded = False
    curr_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(os.path.dirname(curr_dir), "models", "final_model.joblib"),
        os.path.abspath(os.path.join(curr_dir, "../../../models/final_model.joblib")),
        os.path.abspath(os.path.join(curr_dir, "../../../../models/final_model.joblib")),
    ]
    for p in candidates:
        if os.path.exists(p):
            model_loaded = True
            break

    return {
        "status": "healthy" if db_status == "connected" else "degraded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": "1.0.0",
        "model_loaded": model_loaded,
        "database": db_status
    }


@router.get("/model-info")
def model_info():
    """
    Retrieve active loaded model information and training metadata when available.
    """
    curr_dir = os.path.dirname(os.path.abspath(__file__))
    model_candidates = [
        os.path.join(os.path.dirname(curr_dir), "models", "final_model.joblib"),
        os.path.abspath(os.path.join(curr_dir, "../../../models/final_model.joblib")),
        os.path.abspath(os.path.join(curr_dir, "../../../../models/final_model.joblib")),
    ]
    active_model_path = next((p for p in model_candidates if os.path.exists(p)), None)

    metadata_candidates = [
        os.path.join(os.path.dirname(curr_dir), "models", "training_metadata.json"),
        os.path.abspath(os.path.join(curr_dir, "../../../models/training_metadata.json")),
        os.path.abspath(os.path.join(curr_dir, "../../../../models/training_metadata.json")),
    ]
    metadata_path = next((p for p in metadata_candidates if os.path.exists(p)), None)

    info = {
        "available": active_model_path is not None,
        "active_model_path": active_model_path,
    }

    if active_model_path:
        try:
            import joblib
            model = joblib.load(active_model_path)
            info["model_type"] = type(model).__name__
            if hasattr(model, "n_features_in_"):
                info["feature_count"] = int(model.n_features_in_)
            if hasattr(model, "n_estimators"):
                info["n_estimators"] = int(model.n_estimators)
        except Exception as e:
            logger.warning(f"Could not inspect active model: {e}")

        conf_path = os.path.join(os.path.dirname(active_model_path), "conformal_config.json")
        if os.path.exists(conf_path):
            try:
                with open(conf_path, 'r', encoding='utf-8') as f:
                    cc = json.load(f)
                info["conformal_enabled"] = bool(cc.get("enabled", True))
                info["conformal_summary"] = {
                    "method": cc.get("method"),
                    "calibration_method": cc.get("calibration_method"),
                    "alpha_benign": cc.get("alpha_benign"),
                    "alpha_malicious": cc.get("alpha_malicious"),
                    "default_test_eval": cc.get("default_test_eval"),
                    "baseline_binary_test": cc.get("baseline_binary_test"),
                }
            except Exception as e:
                logger.warning(f"Could not inspect conformal config: {e}")
                info["conformal_enabled"] = False
        else:
            info["conformal_enabled"] = False

    if metadata_path:
        try:
            with open(metadata_path, 'r', encoding='utf-8') as f:
                metadata = json.load(f)
            info["metadata_source"] = metadata_path
            info["metadata"] = metadata
            info["metadata_matches_active_model"] = (
                os.path.dirname(metadata_path) == os.path.dirname(active_model_path)
                if active_model_path else False
            )
            return info
        except Exception as e:
            logger.error(f"Failed to read model metadata: {e}")
            info["metadata_error"] = "Error reading model metadata."
            return info

    if active_model_path:
        info["message"] = "Active model loaded, but no accompanying training_metadata.json found."
        return info

    return {"available": False, "message": "No trained model found. Run training pipeline first."}
