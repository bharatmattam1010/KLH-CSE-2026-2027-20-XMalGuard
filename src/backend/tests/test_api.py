import io
import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_root_endpoint():
    """GET / should return 200 with API metadata"""
    response = client.get("/")
    assert response.status_code == 200
    assert response.json().get("message") == "XMalGuard API"


def test_health_endpoint():
    """GET /api/health should return 200 with status 'healthy'"""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data.get("status") == "healthy"
    assert data.get("model_loaded") is True
    assert data.get("database") == "connected"


def test_analyze_invalid_extension():
    """POST /api/analyze with .txt file should return 400"""
    response = client.post(
        "/api/analyze",
        files={"file": ("test.txt", io.BytesIO(b"dummy data"), "text/plain")}
    )
    assert response.status_code == 400


def test_analyze_empty_exe():
    """POST /api/analyze with empty .exe file should return 400"""
    response = client.post(
        "/api/analyze",
        files={"file": ("empty.exe", io.BytesIO(b""), "application/octet-stream")}
    )
    assert response.status_code == 400


def test_analyze_no_file():
    """POST /api/analyze with no file should return 422"""
    response = client.post("/api/analyze")
    assert response.status_code == 422


def test_history_endpoint_with_total_header():
    """GET /api/history should return 200 list and X-Total-Count header"""
    response = client.get("/api/history?skip=0&limit=5")
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert "x-total-count" in response.headers


def test_model_info():
    """GET /api/model-info should return active model metadata matching disk"""
    response = client.get("/api/model-info")
    assert response.status_code == 200
    data = response.json()
    assert data.get("available") is True
    assert data.get("feature_count") == 35
    assert data.get("metadata_matches_active_model") is True


def test_report_not_found():
    """GET /api/report/{missing} should return 404 (not 500)"""
    response = client.get("/api/report/nonexistent-analysis-id")
    assert response.status_code == 404


def test_batch_rejects_non_zip():
    """POST /api/batch with non-zip file should return 400"""
    response = client.post(
        "/api/batch",
        files={"file": ("notzip.exe", io.BytesIO(b"abc"), "application/octet-stream")}
    )
    assert response.status_code == 400
