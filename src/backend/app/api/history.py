import json
import logging
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session
from sqlalchemy import desc

from ..database import get_db
from ..models_db import AnalysisRecord

logger = logging.getLogger(__name__)

router = APIRouter(tags=["History"])


@router.get("/history")
def get_history(
    response: Response,
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db)
):
    """
    Retrieve paginated list of past analysis records.
    Exposes total record count in the X-Total-Count response header.
    """
    total_count = db.query(AnalysisRecord).count()
    response.headers["X-Total-Count"] = str(total_count)

    records = (
        db.query(AnalysisRecord)
        .order_by(desc(AnalysisRecord.timestamp))
        .offset(skip)
        .limit(limit)
        .all()
    )

    result = []
    for record in records:
        pred_str = (record.prediction or "unknown").lower()
        is_unc = (pred_str == "uncertain")
        is_mal = (pred_str == "malicious")
        conf = float(record.confidence or 0.0)
        triage_verdict = "UNCERTAIN" if is_unc else ("MALICIOUS" if is_mal else "BENIGN")
        triage_action = "Escalate to Dynamic Sandbox" if is_unc else ("Auto-Quarantine" if is_mal else "Auto-Allow")

        result.append({
            "id": record.id,
            "filename": record.filename,
            "sha256": record.sha256,
            "created_at": record.timestamp.isoformat() if record.timestamp else None,
            "timestamp": record.timestamp.isoformat() if record.timestamp else None,
            "file_info": {
                "filename": record.filename,
                "hashes": {"sha256": record.sha256}
            },
            "prediction": {
                "prediction": pred_str if pred_str in ("malicious", "benign", "uncertain") else "benign",
                "triage_verdict": triage_verdict,
                "triage_action": triage_action,
                "is_malicious": is_mal,
                "is_uncertain": is_unc,
                "confidence": conf
            },
            "confidence": conf,
            "risk_assessment": {
                "score": float(record.risk_score or 0.0),
                "total_score": float(record.risk_score or 0.0),
                "level": record.risk_level or ("CRITICAL" if is_mal else "LOW"),
                "risk_level": record.risk_level or ("CRITICAL" if is_mal else "LOW"),
            },
            "risk_score": float(record.risk_score or 0.0),
            "risk_level": record.risk_level
        })
    return result


@router.get("/analysis/{analysis_id}")
def get_analysis(analysis_id: str, db: Session = Depends(get_db)):
    """
    Retrieve full details of a specific analysis record by ID.
    """
    record = db.query(AnalysisRecord).filter(AnalysisRecord.id == analysis_id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis record not found")

    # Parse JSON fields back to dicts
    features = json.loads(record.features_json) if record.features_json else {}
    shap_data = json.loads(record.shap_json) if record.shap_json else None
    threat_intel = json.loads(record.threat_intel_json) if record.threat_intel_json else None

    ml_features = features.get("ml_features", features) if isinstance(features, dict) else {}
    display_info = features.get("display_info", {}) if isinstance(features, dict) else {}
    stored_risk = features.get("risk_assessment") if isinstance(features, dict) else None
    stored_triage = features.get("triage") if isinstance(features, dict) else None
    hashes = display_info.get("hashes", {}) if isinstance(display_info, dict) else {}

    pred_str = (record.prediction or "unknown").lower()
    is_unc = (pred_str == "uncertain")
    is_mal = (pred_str == "malicious")
    conf = float(record.confidence or 0.0)
    if isinstance(stored_triage, dict) and stored_triage.get("calibrated_probability") is not None:
        mal_prob = float(stored_triage["calibrated_probability"])
        ben_prob = 1.0 - mal_prob
    else:
        mal_prob = conf if is_mal else max(0.0, 1.0 - conf)
        ben_prob = max(0.0, 1.0 - conf) if is_mal else conf

    triage_verdict = (
        stored_triage.get("triage_verdict")
        if isinstance(stored_triage, dict) and stored_triage.get("triage_verdict")
        else ("UNCERTAIN" if is_unc else ("MALICIOUS" if is_mal else "BENIGN"))
    )
    triage_action = (
        stored_triage.get("triage_action")
        if isinstance(stored_triage, dict) and stored_triage.get("triage_action")
        else ("Escalate to Dynamic Sandbox" if is_unc else ("Auto-Quarantine" if is_mal else "Auto-Allow"))
    )

    default_risk = {
        "score": float(record.risk_score or 0.0),
        "total_score": float(record.risk_score or 0.0),
        "level": record.risk_level or ("CRITICAL" if is_mal else "LOW"),
        "risk_level": record.risk_level or ("CRITICAL" if is_mal else "LOW"),
        "breakdown": {},
        "contributing_factors": [],
        "recommendation": "Further analysis recommended based on recorded risk score.",
    }
    if isinstance(stored_risk, dict):
        risk_assessment = {
            **default_risk,
            **stored_risk,
            "score": float(stored_risk.get("total_score", stored_risk.get("score", record.risk_score or 0.0))),
            "level": stored_risk.get("risk_level", stored_risk.get("level", record.risk_level or ("CRITICAL" if is_mal else "LOW"))),
        }
    else:
        risk_assessment = default_risk

    sha256_val = hashes.get("sha256") or record.sha256
    sha1_val = hashes.get("sha1", "")
    md5_val = hashes.get("md5", "")

    return {
        "analysis_id": record.id,
        "id": record.id,
        "filename": record.filename,
        "timestamp": record.timestamp.isoformat() if record.timestamp else None,
        "created_at": record.timestamp.isoformat() if record.timestamp else None,
        "file_info": {
            "filename": record.filename,
            "file_size": record.file_size,
            "size": record.file_size,
            "sha256": sha256_val,
            "sha1": sha1_val,
            "md5": md5_val,
            "machine_type": ml_features.get("machine_type", 0),
            "subsystem": ml_features.get("subsystem", 0),
            "number_of_sections": ml_features.get("number_of_sections", 0),
            "hashes": {
                "sha256": sha256_val,
                "sha1": sha1_val,
                "md5": md5_val,
            },
            "pe_info": {
                "machine": ml_features.get("machine_type", 0),
                "subsystem": ml_features.get("subsystem", 0),
                "number_of_sections": ml_features.get("number_of_sections", 0),
            },
        },
        "prediction": {
            "prediction": pred_str if pred_str in ("malicious", "benign", "uncertain") else "benign",
            "triage_verdict": triage_verdict,
            "triage_action": triage_action,
            "is_malicious": is_mal,
            "is_uncertain": is_unc,
            "prediction_set": stored_triage.get("prediction_set", []) if isinstance(stored_triage, dict) else [],
            "confidence": conf,
            "malicious_probability": mal_prob,
            "benign_probability": ben_prob,
            "raw_malicious_probability": stored_triage.get("raw_malicious_probability") if isinstance(stored_triage, dict) else None,
            "calibrated_probability": stored_triage.get("calibrated_probability") if isinstance(stored_triage, dict) else None,
            "heuristic_override": stored_triage.get("heuristic_override", False) if isinstance(stored_triage, dict) else False,
            "conformal": stored_triage.get("conformal") if isinstance(stored_triage, dict) else None,
            "probabilities": {
                "malicious": mal_prob,
                "benign": ben_prob
            }
        },
        "risk_assessment": risk_assessment,
        "static_features": {
            "ml_features": ml_features,
            "display_info": display_info,
        },
        "explanation": shap_data,
        "threat_intelligence": threat_intel
    }


@router.delete("/analysis/{analysis_id}")
def delete_analysis(analysis_id: str, db: Session = Depends(get_db)):
    """
    Delete a specific analysis record.
    """
    record = db.query(AnalysisRecord).filter(AnalysisRecord.id == analysis_id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis record not found")

    db.delete(record)
    db.commit()

    return {"message": "Analysis deleted", "id": analysis_id}
