import json
import logging
import re
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from ..database import get_db
from ..models_db import AnalysisRecord
from ..reports.report_generator import ReportGenerator

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Reports"])
report_generator = ReportGenerator()


@router.get("/report/{analysis_id}", response_class=HTMLResponse)
def get_report(
    analysis_id: str,
    format: str = Query("html", description="Report format (default: html)"),
    db: Session = Depends(get_db)
):
    """
    Generate and download a comprehensive HTML report for a specific analysis.
    """
    logger.info(f"Report requested for analysis ID: {analysis_id} in {format} format")

    if format.lower() != "html":
        raise HTTPException(status_code=400, detail="Only 'html' format is currently supported.")

    record = db.query(AnalysisRecord).filter(AnalysisRecord.id == analysis_id).first()

    if not record:
        logger.warning(f"Analysis record {analysis_id} not found for report generation.")
        raise HTTPException(status_code=404, detail="Analysis record not found")

    try:
        features = json.loads(record.features_json) if record.features_json else {}
        shap_data = json.loads(record.shap_json) if record.shap_json else {}
        threat_intel = json.loads(record.threat_intel_json) if record.threat_intel_json else None

        ml_features = features.get("ml_features", features) if isinstance(features, dict) else {}
        display_info = features.get("display_info", {}) if isinstance(features, dict) else {}
        stored_risk = features.get("risk_assessment") if isinstance(features, dict) else None
        hashes = display_info.get("hashes", {}) if isinstance(display_info, dict) else {}

        pred_str = (record.prediction or "unknown").lower()
        is_mal = pred_str == "malicious"
        conf = float(record.confidence or 0.0)
        mal_prob = conf if is_mal else max(0.0, 1.0 - conf)
        ben_prob = max(0.0, 1.0 - conf) if is_mal else conf

        risk_assessment = stored_risk if isinstance(stored_risk, dict) else {
            "total_score": float(record.risk_score or 0.0),
            "risk_level": record.risk_level or ("CRITICAL" if is_mal else "LOW"),
            "breakdown": {},
            "contributing_factors": [],
            "recommendation": (
                "File shows strong indicators of malicious behavior. Immediate investigation and containment recommended."
                if (record.risk_level or "").upper() == "CRITICAL"
                else "Further analysis recommended based on risk score."
            ),
        }

        analysis_data = {
            "analysis_id": record.id,
            "filename": record.filename,
            "timestamp": record.timestamp.isoformat() if record.timestamp else "Unknown",
            "file_info": {
                "filename": record.filename,
                "file_size": record.file_size,
                "sha256": hashes.get("sha256") or record.sha256,
                "sha1": hashes.get("sha1", "N/A"),
                "md5": hashes.get("md5", "N/A"),
                "machine_type": ml_features.get("machine_type", "N/A"),
                "subsystem": ml_features.get("subsystem", "N/A"),
                "number_of_sections": ml_features.get("number_of_sections", "N/A"),
                "hashes": {
                    "sha256": hashes.get("sha256") or record.sha256,
                    "sha1": hashes.get("sha1", "N/A"),
                    "md5": hashes.get("md5", "N/A"),
                },
            },
            "prediction": {
                "prediction": pred_str,
                "confidence": conf,
                "malicious_probability": mal_prob,
                "benign_probability": ben_prob,
            },
            "risk_assessment": risk_assessment,
            "static_features": features,
            "explanation": shap_data,
            "threat_intelligence": threat_intel,
        }

        html_content = report_generator.generate_report(analysis_data)

        safe_short_id = re.sub(r"[^a-zA-Z0-9_-]", "", analysis_id[:8] if analysis_id else "unknown") or "unknown"
        filename = f"xmalguard_report_{safe_short_id}.html"

        return HTMLResponse(
            content=html_content,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Content-Type-Options": "nosniff",
            }
        )
    except Exception as e:
        logger.error(f"Error generating report for {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error during report generation")
