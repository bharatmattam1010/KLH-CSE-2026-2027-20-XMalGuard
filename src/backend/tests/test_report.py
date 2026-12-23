import pytest
from app.reports.report_generator import ReportGenerator


def test_report_generation(sample_analysis_data):
    """Generate report from sample data, verify it contains key HTML elements"""
    generator = ReportGenerator()
    html = generator.generate_report(sample_analysis_data)
    assert html is not None
    assert isinstance(html, str)
    assert "<h1" in html or "<h2" in html or "<div" in html


def test_report_contains_filename(sample_analysis_data):
    """Report HTML should contain the filename"""
    generator = ReportGenerator()
    html = generator.generate_report(sample_analysis_data)
    assert sample_analysis_data["filename"] in html


def test_report_contains_prediction(sample_analysis_data):
    """Report should contain prediction result"""
    generator = ReportGenerator()
    html = generator.generate_report(sample_analysis_data)
    assert sample_analysis_data["prediction"].upper() in html.upper()


def test_report_contains_disclaimer(sample_analysis_data):
    """Report should contain disclaimer text"""
    generator = ReportGenerator()
    html = generator.generate_report(sample_analysis_data)
    assert "educational and research purposes" in html.lower() or "disclaimer" in html.lower()


def test_report_is_valid_html(sample_analysis_data):
    """Report should start with <!DOCTYPE html> or <html>"""
    generator = ReportGenerator()
    html = generator.generate_report(sample_analysis_data).strip()
    assert html.lower().startswith("<!doctype html>") or html.lower().startswith("<html>")


def test_report_escapes_xss_in_filename_and_shap(sample_analysis_data):
    """Report must escape HTML special characters in untrusted fields"""
    data = dict(sample_analysis_data)
    data["filename"] = "<script>alert(1)</script>.exe"
    data["explanation"] = {
        "shap_values": [{"feature": "<img src=x onerror=alert(2)>", "value": 0.42}]
    }
    generator = ReportGenerator()
    html = generator.generate_report(data)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x onerror=alert(2)>" not in html
    assert "&lt;img src=x onerror=alert(2)&gt;" in html
