import io
import os
import uuid
import json
import logging
import shutil
import re
import zipfile
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, UploadFile, File, Depends, HTTPException, status
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..config import get_settings, Settings
from ..database import get_db
from ..models_db import AnalysisRecord
from ..features.pe_extractor import PEFeatureExtractor
from ..models.predict import MalwarePredictor
from ..risk.risk_scorer import RiskScorer

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Analysis"])

# Module-level variables for lazy loading
_predictor: Optional[MalwarePredictor] = None
_explainer = None

# Streaming chunk size for large (up to 20 GB) dataset ZIP uploads
UPLOAD_CHUNK_BYTES = 8 * 1024 * 1024  # 8 MB


def _get_model_paths() -> tuple:
    """Get model file paths, searching configured and known candidate directories."""
    curr_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(os.path.dirname(curr_dir), "models"),
        os.path.abspath(os.path.join(curr_dir, "../../../models")),
        os.path.abspath(os.path.join(curr_dir, "../../../../models")),
    ]
    for d in candidates:
        if os.path.exists(os.path.join(d, "final_model.joblib")):
            return (
                os.path.join(d, "final_model.joblib"),
                os.path.join(d, "scaler.joblib"),
                os.path.join(d, "feature_names.json"),
            )
    return (
        os.path.join(candidates[0], "final_model.joblib"),
        os.path.join(candidates[0], "scaler.joblib"),
        os.path.join(candidates[0], "feature_names.json"),
    )


def _get_risk_scorer(settings: Settings) -> RiskScorer:
    """Instantiate RiskScorer using thresholds from application Settings."""
    return RiskScorer(config={
        "thresholds": {
            "low_max": settings.RISK_LOW_MAX,
            "medium_max": settings.RISK_MEDIUM_MAX,
            "high_max": settings.RISK_HIGH_MAX,
        }
    })


def get_predictor() -> MalwarePredictor:
    """Lazy load MalwarePredictor with proper paths."""
    global _predictor
    if _predictor is None:
        try:
            model_path, scaler_path, feature_names_path = _get_model_paths()
            _predictor = MalwarePredictor(model_path, scaler_path, feature_names_path)
            if not _predictor.is_loaded():
                raise RuntimeError("Model files not found")
        except Exception as e:
            logger.error(f"Failed to load MalwarePredictor: {e}")
            _predictor = None
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Model not loaded. Run the training pipeline first."
            )
    return _predictor


def get_explainer():
    """Lazy load ShapExplainer reusing the already-loaded MalwarePredictor artifacts."""
    global _explainer
    if _explainer is None:
        try:
            from ..explainability.shap_explainer import ShapExplainer
            predictor = get_predictor()
            model_path, scaler_path, feature_names_path = _get_model_paths()
            _explainer = ShapExplainer(
                model_path,
                scaler_path,
                feature_names_path,
                model=predictor.model,
                scaler=predictor.scaler,
                feature_names=predictor.feature_names,
            )
        except Exception as e:
            logger.warning(f"Failed to load ShapExplainer: {e}")
            _explainer = None
    return _explainer


def _sanitize_filename(filename: str) -> str:
    """
    Sanitize the original filename.
    Removes path components, limits to 255 chars, keeps only safe characters.
    """
    filename = os.path.basename(filename)
    filename = re.sub(r'[^a-zA-Z0-9.\-_]', '_', filename)
    return filename[:255]


def _validate_file(file: UploadFile, settings: Settings) -> None:
    """
    Validate uploaded file extension and size.
    Raises HTTPException if invalid.
    """
    filename = file.filename or ""
    ext = os.path.splitext(filename)[1].lower()
    allowed_exts = settings.allowed_extensions_list
    if ext not in allowed_exts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid file extension '{ext}'. Allowed: {', '.join(allowed_exts)}"
        )

    file.file.seek(0, os.SEEK_END)
    size = file.file.tell()
    file.file.seek(0)

    if size == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty."
        )

    max_size = settings.max_upload_size_bytes
    if size > max_size:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File too large ({size} bytes). Maximum: {max_size} bytes."
        )


def _safe_process_zip(zip_path: str, extract_dir: str, settings: Settings) -> tuple[list[str], list[dict]]:
    """
    Safely inspect a ZIP archive (supports ZIP64 > 4 GB):
      - Validates all member paths against Zip Slip (path traversal).
      - Extracts only .exe/.dll PE files (enforcing file count and uncompressed byte caps).
      - Streams .jsonl/.json EMBER dataset rows directly from the archive without
        extracting multi-GB dataset files to disk.
    """
    base_dir = os.path.realpath(extract_dir)
    os.makedirs(base_dir, exist_ok=True)
    max_uncompressed = settings.max_batch_uncompressed_bytes
    max_files = settings.MAX_BATCH_FILES
    max_jsonl = settings.MAX_BATCH_JSONL_RECORDS

    files_to_scan: list[str] = []
    json_lines_to_scan: list[dict] = []
    total_extracted_bytes = 0

    with zipfile.ZipFile(zip_path, 'r', allowZip64=True) as zip_ref:
        infos = zip_ref.infolist()
        if len(infos) > max_files:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"ZIP contains too many entries ({len(infos)}). Maximum: {max_files}."
            )

        for info in infos:
            if info.is_dir():
                continue

            # Zip Slip guard applies to EVERY archive member
            target_path = os.path.realpath(os.path.join(base_dir, info.filename))
            if not target_path.startswith(base_dir + os.sep):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Unsafe path detected inside ZIP archive: {info.filename}"
                )

            lower_name = info.filename.lower()
            if lower_name.endswith(('.exe', '.dll')):
                total_extracted_bytes += info.file_size
                if total_extracted_bytes > max_uncompressed:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Extracted PE files exceed maximum allowed size ({settings.MAX_BATCH_UNCOMPRESSED_SIZE_GB} GB)."
                    )
                os.makedirs(os.path.dirname(target_path), exist_ok=True)
                with zip_ref.open(info, 'r') as src, open(target_path, 'wb') as dst:
                    shutil.copyfileobj(src, dst, length=UPLOAD_CHUNK_BYTES)
                files_to_scan.append(target_path)

            elif lower_name.endswith(('.jsonl', '.json')) and len(json_lines_to_scan) < max_jsonl:
                try:
                    with zip_ref.open(info, 'r') as raw_stream:
                        text_stream = io.TextIOWrapper(raw_stream, encoding='utf-8', errors='replace')
                        for line in text_stream:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                obj = json.loads(line)
                                if isinstance(obj, dict) and ('header' in obj or 'sha256' in obj):
                                    json_lines_to_scan.append(obj)
                                    if len(json_lines_to_scan) >= max_jsonl:
                                        break
                            except Exception:
                                pass
                except Exception as e:
                    logger.warning(f"Failed streaming JSONL member {info.filename}: {e}")

    return files_to_scan, json_lines_to_scan


def _apply_heuristic_override(prediction_result: dict, risk_assessment: dict, explanation_result: Optional[dict]) -> dict:
    """
    Escalate verdict to MALICIOUS when composite risk is HIGH/CRITICAL,
    and ensure SHAP summary always matches the final 3-way conformal triage verdict.
    """
    raw_ml_prob = prediction_result.get("raw_malicious_probability", prediction_result.get("malicious_probability", 0.0))
    cal_prob = prediction_result.get("calibrated_probability", prediction_result.get("malicious_probability", 0.0))
    triage = str(prediction_result.get("triage_verdict", prediction_result.get("prediction", "unknown"))).upper()

    if risk_assessment.get("risk_level") in ("HIGH", "CRITICAL") and not prediction_result.get("is_malicious"):
        logger.info(f"Heuristic override triggered: Risk level is {risk_assessment.get('risk_level')} (cal prob={cal_prob:.2f})")
        override_prob = min(0.99, max(cal_prob, risk_assessment.get("total_score", 0.0) / 100.0))
        prediction_result["is_malicious"] = True
        prediction_result["is_uncertain"] = False
        prediction_result["prediction"] = "malicious"
        prediction_result["triage_verdict"] = "MALICIOUS"
        prediction_result["triage_action"] = "Auto-Quarantine"
        prediction_result["malicious_probability"] = override_prob
        prediction_result["benign_probability"] = 1.0 - override_prob
        prediction_result["confidence"] = override_prob
        prediction_result["heuristic_override"] = True
        prediction_result["raw_ml_malicious_probability"] = raw_ml_prob
        if "probabilities" not in prediction_result:
            prediction_result["probabilities"] = {}
        prediction_result["probabilities"]["malicious"] = override_prob
        prediction_result["probabilities"]["benign"] = 1.0 - override_prob

        if explanation_result and isinstance(explanation_result.get("formatted"), dict):
            explanation_result["formatted"]["summary"] = (
                f"Calibrated ML estimated {cal_prob * 100:.1f}% malicious probability (raw RF: {raw_ml_prob * 100:.1f}%), "
                f"which conformal prediction alone labeled {triage}. Because composite heuristic risk is "
                f"{risk_assessment.get('risk_level')} ({risk_assessment.get('total_score', 0.0):.1f}/100), "
                f"the final verdict was escalated to MALICIOUS. Feature attributions below reflect the underlying ML model:"
            )
    elif prediction_result.get("is_uncertain") and explanation_result and isinstance(explanation_result.get("formatted"), dict):
        pred_set = prediction_result.get("prediction_set") or []
        set_str = "{" + ", ".join(s.upper() for s in pred_set) + "}" if pred_set else "∅ (OOD)"
        explanation_result["formatted"]["summary"] = (
            f"Conformal triage labeled this file UNCERTAIN — ESCALATE TO DYNAMIC SANDBOX "
            f"(prediction set {set_str}, calibrated malicious probability {cal_prob * 100:.1f}%, raw RF {raw_ml_prob * 100:.1f}%). "
            f"The ML model cannot guarantee low error on this sample alone; inspect the SHAP features below:"
        )
    return prediction_result


@router.post("/analyze")
async def analyze_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """
    Main analysis endpoint. Accepts a PE file upload, extracts static features,
    runs ML prediction, generates SHAP explanation, queries threat intelligence,
    and calculates a risk score. Returns a comprehensive analysis result.

    SAFETY: The uploaded file is NEVER executed. It is only parsed for static features.
    """
    settings = get_settings()

    # Validate file
    _validate_file(file, settings)

    sanitized_filename = _sanitize_filename(file.filename or "unknown_file")
    temp_filename = f"{uuid.uuid4()}{os.path.splitext(sanitized_filename)[1]}"

    temp_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "temp_uploads")
    os.makedirs(temp_dir, exist_ok=True)
    temp_path = os.path.join(temp_dir, temp_filename)

    try:
        # Save file to temp directory with UUID name
        with open(temp_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        logger.info(f"Processing file: {sanitized_filename}")

        # ── Step 1: Extract Features ──
        extractor = PEFeatureExtractor()
        try:
            features = extractor.extract_features(temp_path)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid PE file: {str(e)}")
        except Exception as e:
            logger.error(f"Feature extraction failed: {e}")
            raise HTTPException(status_code=400, detail=f"Feature extraction failed: {str(e)}")

        ml_features = features.get("ml_features", {})
        display_info = features.get("display_info", {})
        hashes = display_info.get("hashes", {})
        file_size = features.get("file_size", 0)
        machine_type = ml_features.get("machine_type", 0)
        subsystem = ml_features.get("subsystem", 0)
        number_of_sections = ml_features.get("number_of_sections", 0)

        # Build file_info with both flat and nested keys for full API compatibility
        file_info = {
            "filename": sanitized_filename,
            "file_size": file_size,
            "size": file_size,
            "sha256": hashes.get("sha256", ""),
            "sha1": hashes.get("sha1", ""),
            "md5": hashes.get("md5", ""),
            "machine_type": machine_type,
            "subsystem": subsystem,
            "number_of_sections": number_of_sections,
            "hashes": {
                "sha256": hashes.get("sha256", ""),
                "sha1": hashes.get("sha1", ""),
                "md5": hashes.get("md5", ""),
            },
            "pe_info": {
                "machine": machine_type,
                "subsystem": subsystem,
                "number_of_sections": number_of_sections,
            },
        }

        # ── Step 2: ML Prediction ──
        predictor = get_predictor()
        try:
            prediction_result = predictor.predict(ml_features)
        except Exception as e:
            logger.error(f"Prediction failed: {e}")
            raise HTTPException(status_code=500, detail="Prediction failed. Model may be corrupted.")

        ml_probability = prediction_result.get("malicious_probability", 0.0)

        # ── Step 3: SHAP Explanation ──
        explanation_result = None
        try:
            explainer = get_explainer()
            if explainer is not None:
                shap_raw = explainer.explain(ml_features)
                from ..explainability.explanation_formatter import ExplanationFormatter
                formatter = ExplanationFormatter()
                formatted = formatter.format_explanation(
                    shap_result=shap_raw,
                    prediction=prediction_result.get("prediction", "unknown"),
                    confidence=prediction_result.get("confidence", 0.0),
                )
                explanation_result = {
                    "shap_values": shap_raw.get("shap_values", []),
                    "top_malicious_contributors": shap_raw.get("top_malicious_contributors", []),
                    "top_benign_contributors": shap_raw.get("top_benign_contributors", []),
                    "plot_data": shap_raw.get("plot_data", {}),
                    "formatted": formatted,
                }
        except Exception as e:
            logger.warning(f"SHAP explanation failed (non-critical): {e}")

        # ── Step 4: Threat Intelligence (run in threadpool to avoid blocking event loop) ──
        threat_intel_result = None
        try:
            from ..threat_intel import get_threat_intel_provider
            ti_provider = get_threat_intel_provider()
            if ti_provider is not None and file_info.get("sha256"):
                threat_intel_result = await run_in_threadpool(ti_provider.lookup, file_info["sha256"])
        except Exception as e:
            logger.warning(f"Threat intelligence lookup failed (non-critical): {e}")

        # ── Step 5: Risk Assessment ──
        try:
            scorer = _get_risk_scorer(settings)
            risk_assessment = scorer.calculate_risk_score(
                ml_probability=ml_probability,
                features=ml_features,
                threat_intel=threat_intel_result,
            )
            prediction_result = _apply_heuristic_override(prediction_result, risk_assessment, explanation_result)
        except Exception as e:
            logger.warning(f"Risk calculation failed: {e}")
            risk_assessment = {
                "total_score": round(ml_probability * 100, 1),
                "risk_level": "UNKNOWN",
                "breakdown": {},
                "contributing_factors": ["Risk calculation failed — using ML probability only"],
                "recommendation": "Unable to calculate comprehensive risk score.",
            }

        # ── Step 6: Save to Database ──
        analysis_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc)

        record = AnalysisRecord(
            id=analysis_id,
            filename=sanitized_filename,
            sha256=file_info.get("sha256", ""),
            file_size=file_info.get("file_size", 0),
            timestamp=timestamp,
            prediction=prediction_result.get("prediction", "unknown"),
            confidence=prediction_result.get("confidence", 0.0),
            risk_score=risk_assessment.get("total_score", 0.0),
            risk_level=risk_assessment.get("risk_level", "UNKNOWN"),
            features_json=json.dumps({
                "ml_features": ml_features,
                "display_info": display_info,
                "risk_assessment": risk_assessment,
                "triage": {
                    "triage_verdict": prediction_result.get("triage_verdict"),
                    "triage_action": prediction_result.get("triage_action"),
                    "is_uncertain": prediction_result.get("is_uncertain", False),
                    "prediction_set": prediction_result.get("prediction_set", []),
                    "raw_malicious_probability": prediction_result.get("raw_malicious_probability"),
                    "calibrated_probability": prediction_result.get("calibrated_probability"),
                    "heuristic_override": prediction_result.get("heuristic_override", False),
                    "conformal": prediction_result.get("conformal"),
                },
            }),
            shap_json=json.dumps(explanation_result) if explanation_result else None,
            threat_intel_json=json.dumps(threat_intel_result) if threat_intel_result else None,
        )

        db.add(record)
        db.commit()

        # ── Step 7: Return Response ──
        return {
            "analysis_id": analysis_id,
            "filename": sanitized_filename,
            "timestamp": timestamp.isoformat(),
            "file_info": file_info,
            "prediction": prediction_result,
            "risk_assessment": risk_assessment,
            "static_features": {
                "ml_features": ml_features,
                "display_info": display_info,
            },
            "explanation": explanation_result,
            "threat_intelligence": threat_intel_result,
        }

    finally:
        # Always clean up temp file
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
                logger.debug(f"Cleaned up temp file: {temp_filename}")
            except Exception as e:
                logger.error(f"Failed to remove temp file: {e}")


def map_ember_to_ml_features(obj: dict) -> dict:
    """
    Map an EMBER JSONL record to the 35-feature schema using the shared leak-free mapper.
    """
    from ..models.ember_mapper import map_ember_record
    return map_ember_record(obj)


@router.post("/batch")
async def analyze_batch(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """
    Accepts a .zip file containing PE files (.exe/.dll) or EMBER .jsonl rows.
    Safely extracts the zip, scans entries, saves to DB, and returns a batch summary.
    """
    settings = get_settings()
    filename_raw = file.filename or ""
    if not filename_raw.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip files are supported for batch analysis.")

    file.file.seek(0, os.SEEK_END)
    zip_size = file.file.tell()
    file.file.seek(0)
    if zip_size == 0:
        raise HTTPException(status_code=400, detail="Uploaded ZIP file is empty.")
    max_zip_bytes = settings.max_batch_zip_bytes
    if zip_size > max_zip_bytes:
        raise HTTPException(
            status_code=400,
            detail=f"ZIP file too large ({zip_size / (1024**3):.2f} GB). Maximum: {settings.MAX_BATCH_ZIP_SIZE_GB} GB."
        )

    temp_zip = f"{uuid.uuid4()}.zip"
    temp_dir_base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "temp_uploads")
    os.makedirs(temp_dir_base, exist_ok=True)
    temp_zip_path = os.path.join(temp_dir_base, temp_zip)
    extract_dir = os.path.join(temp_dir_base, str(uuid.uuid4()))

    try:
        # Stream uploaded ZIP to disk in 8 MB chunks to keep RAM flat on multi-GB datasets
        written = 0
        with open(temp_zip_path, "wb") as buffer:
            while True:
                chunk = await file.read(UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_zip_bytes:
                    raise HTTPException(
                        status_code=400,
                        detail=f"ZIP file exceeds maximum allowed size ({settings.MAX_BATCH_ZIP_SIZE_GB} GB)."
                    )
                buffer.write(chunk)

        try:
            files_to_scan, json_lines_to_scan = await run_in_threadpool(
                _safe_process_zip, temp_zip_path, extract_dir, settings
            )
        except zipfile.BadZipFile:
            raise HTTPException(status_code=400, detail="Uploaded file is not a valid ZIP archive.")

        if not files_to_scan and not json_lines_to_scan:
            raise HTTPException(status_code=400, detail="No .exe, .dll, or .jsonl dataset files found in the ZIP.")

        results = []
        extractor = PEFeatureExtractor()
        predictor = get_predictor()
        explainer = get_explainer()
        scorer = _get_risk_scorer(settings)

        from ..threat_intel import get_threat_intel_provider
        ti_provider = get_threat_intel_provider()

        items_to_process = []
        for filepath in files_to_scan:
            try:
                extracted = extractor.extract_features(filepath)
                items_to_process.append({
                    'filepath': filepath,
                    'filename': os.path.basename(filepath),
                    'ml_features': extracted['ml_features'],
                    'display_info': extracted.get('display_info', {}),
                    'file_size': extracted.get('file_size', 0),
                })
            except Exception as e:
                logger.error(f"Error processing {filepath}: {e}")
                results.append({
                    "analysis_id": None,
                    "filename": os.path.basename(filepath),
                    "prediction": "ERROR",
                    "confidence": 0,
                    "risk_level": "UNKNOWN",
                    "top_malicious": "Error",
                    "top_benign": "Error",
                    "threat_type": "Error",
                    "malware_family": "Error"
                })

        for obj in json_lines_to_scan:
            sha256 = obj.get("sha256", "unknown")
            items_to_process.append({
                'filepath': f"Dataset_{sha256[:8]}",
                'filename': f"Dataset_{sha256[:8]}.jsonl",
                'ml_features': map_ember_to_ml_features(obj),
                'display_info': {"hashes": {"sha256": sha256}},
                'file_size': int(obj.get("general", {}).get("size", 0) or 0),
            })

        for item in items_to_process:
            try:
                filepath = item['filepath']
                filename = item['filename']
                ml_features = item['ml_features']
                display_info = item['display_info']
                hashes = display_info.get("hashes", {})

                pred = predictor.predict(ml_features)

                # Threat Intel BEFORE risk scoring so it contributes consistently
                threat_intel_result = None
                if ti_provider and hashes.get("sha256"):
                    try:
                        threat_intel_result = await run_in_threadpool(ti_provider.lookup, hashes["sha256"])
                    except Exception:
                        pass

                risk = scorer.calculate_risk_score(
                    ml_probability=pred['malicious_probability'],
                    features=ml_features,
                    threat_intel=threat_intel_result,
                )

                top_malicious = "None"
                top_benign = "None"
                explanation_result = None

                if explainer:
                    exp = explainer.explain(ml_features)
                    if exp and 'shap_values' in exp:
                        shap_vals = exp['shap_values']
                        if shap_vals:
                            pos_vals = [x for x in shap_vals if x['value'] > 0]
                            neg_vals = [x for x in shap_vals if x['value'] < 0]

                            if pos_vals:
                                pos_vals.sort(key=lambda x: x['value'], reverse=True)
                                top_malicious = f"{pos_vals[0]['feature']} (+{pos_vals[0]['value']:.2f})"

                            if neg_vals:
                                neg_vals.sort(key=lambda x: x['value'])
                                top_benign = f"{neg_vals[0]['feature']} ({neg_vals[0]['value']:.2f})"

                        from ..explainability.explanation_formatter import ExplanationFormatter
                        formatter = ExplanationFormatter()
                        formatted = formatter.format_explanation(
                            shap_result=exp,
                            prediction="malicious" if pred.get('prediction') == 'malicious' else "benign",
                            confidence=pred.get("confidence", 0.0),
                        )
                        explanation_result = {
                            "shap_values": exp.get("shap_values", []),
                            "top_malicious_contributors": exp.get("top_malicious_contributors", []),
                            "top_benign_contributors": exp.get("top_benign_contributors", []),
                            "plot_data": exp.get("plot_data", {}),
                            "formatted": formatted,
                        }

                pred = _apply_heuristic_override(pred, risk, explanation_result)
                is_mal = bool(pred.get('is_malicious', False))
                is_unc = bool(pred.get('is_uncertain', False))
                verdict_lower = "uncertain" if is_unc else ("malicious" if is_mal else "benign")
                verdict_upper = verdict_lower.upper()

                # Save to Database
                analysis_id = str(uuid.uuid4())
                timestamp = datetime.now(timezone.utc)
                record = AnalysisRecord(
                    id=analysis_id,
                    filename=filename,
                    sha256=hashes.get("sha256", ""),
                    file_size=item.get("file_size", 0),
                    timestamp=timestamp,
                    prediction=verdict_lower,
                    confidence=float(pred.get('confidence', 0)),
                    risk_score=risk.get('total_score', 0.0),
                    risk_level=risk.get('risk_level', 'UNKNOWN'),
                    features_json=json.dumps({
                        "ml_features": ml_features,
                        "display_info": display_info,
                        "risk_assessment": risk,
                        "triage": {
                            "triage_verdict": pred.get("triage_verdict", verdict_upper),
                            "triage_action": pred.get("triage_action"),
                            "is_uncertain": is_unc,
                            "prediction_set": pred.get("prediction_set", []),
                            "raw_malicious_probability": pred.get("raw_malicious_probability"),
                            "calibrated_probability": pred.get("calibrated_probability"),
                            "heuristic_override": pred.get("heuristic_override", False),
                            "conformal": pred.get("conformal"),
                        },
                    }),
                    shap_json=json.dumps(explanation_result) if explanation_result else None,
                    threat_intel_json=json.dumps(threat_intel_result) if threat_intel_result else None,
                )
                db.add(record)
                db.commit()

                # Extract TI for batch summary
                ti_type = "Unknown"
                ti_family = "Unknown"
                if threat_intel_result:
                    raw_cat = threat_intel_result.get("threat_type") or threat_intel_result.get("malware_category")
                    ti_type = str(raw_cat).title() if raw_cat else "Unknown"
                    ti_family = str(threat_intel_result.get("malware_family") or "Unknown")

                results.append({
                    "analysis_id": analysis_id,
                    "filename": filename,
                    "prediction": verdict_upper,
                    "triage_verdict": verdict_upper,
                    "triage_action": pred.get("triage_action"),
                    "is_uncertain": is_unc,
                    "prediction_set": pred.get("prediction_set", []),
                    "confidence": float(pred.get('confidence', 0)),
                    "risk_level": risk.get('risk_level', 'UNKNOWN'),
                    "top_malicious": top_malicious,
                    "top_benign": top_benign,
                    "threat_type": ti_type,
                    "malware_family": ti_family
                })
            except Exception as e:
                logger.error(f"Error processing {filepath}: {e}")
                results.append({
                    "analysis_id": None,
                    "filename": os.path.basename(filepath),
                    "prediction": "ERROR",
                    "confidence": 0,
                    "risk_level": "UNKNOWN",
                    "top_malicious": "Error",
                    "top_benign": "Error",
                    "threat_type": "Error",
                    "malware_family": "Error"
                })

        return {
            "batch_id": str(uuid.uuid4()),
            "total_files": len(results),
            "results": results
        }
    finally:
        if os.path.exists(temp_zip_path):
            os.remove(temp_zip_path)
        if os.path.exists(extract_dir):
            shutil.rmtree(extract_dir, ignore_errors=True)
