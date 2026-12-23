import pytest
from app.risk.risk_scorer import RiskScorer


@pytest.fixture
def scorer():
    return RiskScorer()


def _clean_features():
    return {
        "file_entropy": 0.0,
        "suspicious_import_count": 0,
        "has_upx_signature": 0,
        "high_entropy_sections": 0,
        "suspicious_string_count": 0,
        "has_network_imports": 0,
        "has_crypto_imports": 0,
        "has_process_imports": 0,
        "has_debug_imports": 0,
    }


def _severe_features():
    return {
        "file_entropy": 7.9,
        "suspicious_import_count": 10,
        "has_upx_signature": 1,
        "high_entropy_sections": 4,
        "suspicious_string_count": 10,
        "has_network_imports": 1,
        "has_crypto_imports": 1,
        "has_process_imports": 1,
        "has_debug_imports": 1,
    }


def test_risk_score_zero(scorer):
    """All zeros should give LOW risk score"""
    result = scorer.calculate_risk_score(0.0, _clean_features())
    assert result["total_score"] == 0.0
    assert result["risk_level"] == "LOW"


def test_risk_score_high_ml(scorer):
    """High ML probability with severe static indicators should give CRITICAL risk"""
    ti = {"available": True, "detection_rate": 0.9}
    result = scorer.calculate_risk_score(0.95, _severe_features(), threat_intel=ti)
    assert result["total_score"] >= 75
    assert result["risk_level"] == "CRITICAL"


def test_risk_score_with_threat_intel(scorer):
    """Threat intel detections should increase composite risk score"""
    base_result = scorer.calculate_risk_score(0.5, _clean_features())
    ti_result = scorer.calculate_risk_score(
        0.5, _clean_features(), threat_intel={"available": True, "detection_rate": 0.5}
    )
    assert ti_result["total_score"] > base_result["total_score"]


def test_risk_score_without_threat_intel(scorer):
    """Without TI should still calculate score cleanly"""
    result = scorer.calculate_risk_score(0.5, _clean_features(), threat_intel=None)
    assert isinstance(result["total_score"], (int, float))
    assert result["total_score"] == pytest.approx(25.0)


def test_risk_level_low(scorer):
    """Score 0-24 should be LOW"""
    result = scorer.calculate_risk_score(0.2, _clean_features())
    assert result["total_score"] <= 24
    assert result["risk_level"] == "LOW"


def test_risk_level_medium(scorer):
    """Score 25-49 should be MEDIUM"""
    result = scorer.calculate_risk_score(0.7, _clean_features())
    assert 25 <= result["total_score"] <= 49
    assert result["risk_level"] == "MEDIUM"


def test_risk_level_high(scorer):
    """Score 50-74 should be HIGH"""
    feats = _clean_features()
    feats["file_entropy"] = 6.5
    feats["suspicious_import_count"] = 4
    feats["has_network_imports"] = 1
    result = scorer.calculate_risk_score(0.9, feats)
    assert 50 <= result["total_score"] <= 74
    assert result["risk_level"] == "HIGH"


def test_risk_level_critical(scorer):
    """UPX + extreme entropy (>7.5) should escalate to CRITICAL (>=75)"""
    feats = _clean_features()
    feats["has_upx_signature"] = 1
    feats["file_entropy"] = 7.8
    result = scorer.calculate_risk_score(0.5, feats)
    assert result["total_score"] >= 75
    assert result["risk_level"] == "CRITICAL"


def test_risk_score_capped_at_100(scorer):
    """Extreme values shouldn't exceed 100"""
    ti = {"available": True, "detection_rate": 1.0}
    result = scorer.calculate_risk_score(1.0, _severe_features(), threat_intel=ti)
    assert result["total_score"] <= 100.0


def test_risk_breakdown_present(scorer):
    """Result should contain breakdown with all 4 expected components"""
    result = scorer.calculate_risk_score(0.5, _clean_features())
    assert "breakdown" in result
    breakdown = result["breakdown"]
    assert "ml_score" in breakdown
    assert "static_indicators" in breakdown
    assert "threat_intel" in breakdown
    assert "other_indicators" in breakdown
