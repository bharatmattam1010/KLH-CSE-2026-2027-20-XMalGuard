import html
import logging
from typing import Dict, Any

logger = logging.getLogger(__name__)

class ReportGenerator:
    """
    Generates HTML reports from malware analysis data.
    """

    def __init__(self):
        # Color palettes
        self.risk_colors = {
            "LOW": "#28a745",
            "MEDIUM": "#ffc107",
            "HIGH": "#fd7e14",
            "CRITICAL": "#dc3545"
        }

    def _generate_css(self) -> str:
        """Returns embedded CSS for the HTML report."""
        return """
        <style>
            :root {
                --primary: #1a1a2e;
                --text-color: #333;
                --bg-color: #fff;
                --border-color: #e0e0e0;
            }
            body {
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
                color: var(--text-color);
                background-color: var(--bg-color);
                line-height: 1.6;
                margin: 0;
                padding: 0;
            }
            .container {
                max-width: 900px;
                margin: 0 auto;
                padding: 20px;
            }
            .header {
                background-color: var(--primary);
                color: white;
                padding: 20px;
                text-align: center;
                border-radius: 8px 8px 0 0;
            }
            .header h1 { margin: 0 0 10px 0; }
            .header p { margin: 0; font-size: 0.9em; opacity: 0.8; }
            .section {
                background: white;
                border: 1px solid var(--border-color);
                padding: 20px;
                margin-bottom: 20px;
                border-radius: 0 0 8px 8px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.05);
            }
            h2 {
                color: var(--primary);
                border-bottom: 2px solid var(--primary);
                padding-bottom: 5px;
                margin-top: 0;
            }
            table {
                width: 100%;
                border-collapse: collapse;
                margin-bottom: 15px;
            }
            th, td {
                padding: 10px;
                border: 1px solid var(--border-color);
                text-align: left;
            }
            th { background-color: #f8f9fa; }
            tr:nth-child(even) { background-color: #f8f9fa; }
            .badge {
                display: inline-block;
                padding: 5px 10px;
                border-radius: 4px;
                color: white;
                font-weight: bold;
                font-size: 0.9em;
            }
            .badge-malicious { background-color: #dc3545; }
            .badge-benign { background-color: #28a745; }
            .badge-uncertain { background-color: #d97706; }
            .shap-bar-container {
                width: 100%;
                background-color: #f0f0f0;
                border-radius: 4px;
                overflow: hidden;
                position: relative;
                height: 20px;
                display: flex;
            }
            .shap-axis {
                width: 1px;
                background: #333;
                position: absolute;
                left: 50%;
                height: 100%;
                z-index: 2;
            }
            .shap-bar {
                height: 100%;
                position: absolute;
                top: 0;
                z-index: 1;
            }
            .shap-bar.positive { background-color: #dc3545; left: 50%; }
            .shap-bar.negative { background-color: #0d6efd; right: 50%; }
            .disclaimer {
                font-size: 0.85em;
                color: #666;
                text-align: center;
                margin-top: 40px;
                padding: 20px;
                border-top: 1px solid var(--border-color);
            }
            @media print {
                body { background-color: white; }
                .container { box-shadow: none; max-width: 100%; }
                .section { box-shadow: none; border: 1px solid #ccc; page-break-inside: avoid; }
            }
        </style>
        """

    def generate_report(self, analysis_data: Dict[str, Any]) -> str:
        """
        Generates a complete HTML report string from analysis data.
        
        Args:
            analysis_data: Dictionary containing all analysis results.
            
        Returns:
            str: The HTML content of the report.
        """
        logger.info(f"Generating HTML report for analysis {analysis_data.get('analysis_id')}")
        
        # Safely extract data
        file_info = analysis_data.get("file_info") or {}
        raw_prediction = analysis_data.get("prediction", {})
        if isinstance(raw_prediction, dict):
            prediction = raw_prediction
        else:
            pred_str = str(raw_prediction) if raw_prediction is not None else "UNKNOWN"
            prediction = {
                "prediction": pred_str,
                "confidence": analysis_data.get("confidence", 0.0),
                "malicious_probability": analysis_data.get("malicious_probability", 0.0),
                "benign_probability": analysis_data.get("benign_probability", 0.0),
            }
        risk_data = analysis_data.get("risk_assessment") or {}
        explanation = analysis_data.get("explanation") or {}
        threat_intel = analysis_data.get("threat_intelligence") or analysis_data.get("threat_intel")

        css = self._generate_css()

        # Risk assessment breakdown
        risk_score = float(risk_data.get("total_score", risk_data.get("score", analysis_data.get("risk_score", 0.0))) or 0.0)
        risk_level = str(risk_data.get("risk_level", risk_data.get("level", analysis_data.get("risk_level", "UNKNOWN"))) or "UNKNOWN")
        risk_color = self.risk_colors.get(risk_level.upper(), "#6c757d")

        # Prediction (3-way conformal triage)
        pred_label = str(prediction.get("triage_verdict") or prediction.get("prediction", "UNKNOWN")).upper()
        if pred_label == "UNCERTAIN" or prediction.get("is_uncertain"):
            pred_label = "UNCERTAIN"
            pred_badge_class = "badge-uncertain"
        elif pred_label == "MALICIOUS":
            pred_badge_class = "badge-malicious"
        else:
            pred_badge_class = "badge-benign"
        pred_conf = float(prediction.get("confidence", 0.0) or 0.0) * 100
        mal_prob = float(prediction.get("malicious_probability", 0.0) or 0.0) * 100
        ben_prob = float(prediction.get("benign_probability", 0.0) or 0.0) * 100
        triage_action = html.escape(str(prediction.get("triage_action") or ("Escalate to Dynamic Sandbox" if pred_label == "UNCERTAIN" else ("Auto-Quarantine" if pred_label == "MALICIOUS" else "Auto-Allow"))))
        conformal = prediction.get("conformal") if isinstance(prediction.get("conformal"), dict) else None
        pred_set = prediction.get("prediction_set") or (conformal.get("prediction_set") if conformal else [])
        set_str = html.escape("{ " + ", ".join(str(s).upper() for s in pred_set) + " }") if pred_set else html.escape("N/A")
        raw_prob_val = prediction.get("raw_malicious_probability")
        raw_prob_line = f" (Raw RF: {float(raw_prob_val) * 100:.2f}%)" if raw_prob_val is not None else ""
        conformal_html = ""
        if conformal:
            conformal_html = f"""
            <p><strong>Triage Action:</strong> {triage_action}</p>
            <p><strong>Conformal Prediction Set C(x):</strong> {set_str}
               &nbsp;|&nbsp; <strong>Calibration:</strong> {html.escape(str(conformal.get('calibration_method', 'N/A')))}
               &nbsp;|&nbsp; <strong>α<sub>b</sub>/α<sub>m</sub>:</strong> {float(conformal.get('alpha_benign', 0))*100:.1f}% / {float(conformal.get('alpha_malicious', 0))*100:.1f}%</p>
            """

        # Resolve file metadata across both flat (/api/analyze) and nested (/api/analysis/{id}) shapes
        hashes = file_info.get("hashes") if isinstance(file_info.get("hashes"), dict) else {}
        sha256_val = hashes.get("sha256") or file_info.get("sha256") or analysis_data.get("hash_sha256") or "N/A"
        sha1_val = hashes.get("sha1") or file_info.get("sha1") or analysis_data.get("hash_sha1") or "N/A"
        md5_val = hashes.get("md5") or file_info.get("md5") or analysis_data.get("hash_md5") or "N/A"
        file_size_val = file_info.get("file_size", file_info.get("size", analysis_data.get("file_size", "N/A")))
        pe_info = file_info.get("pe_info") if isinstance(file_info.get("pe_info"), dict) else {}
        arch_raw = file_info.get("architecture") or pe_info.get("machine") or file_info.get("machine_type", "N/A")
        if arch_raw == 332:
            arch_val = "x86 (32-bit)"
        elif arch_raw == 34404:
            arch_val = "x64 (64-bit)"
        else:
            arch_val = str(arch_raw)
        subsystem_val = str(file_info.get("subsystem", pe_info.get("subsystem", "N/A")))

        # Breakdown HTML
        breakdown_html = ""
        breakdown = risk_data.get("breakdown") or {}
        for component, scores in breakdown.items():
            comp_label = html.escape(str(component).replace("_", " ").title())
            if isinstance(scores, dict):
                score_num = float(scores.get("score", 0.0) or 0.0)
                max_num = float(scores.get("max", 0.0) or 0.0)
                score_str = f"{score_num:.1f} / {max_num:.1f}"
            else:
                score_str = f"{float(scores or 0.0):.1f}"
            breakdown_html += f"<tr><td>{comp_label}</td><td>{html.escape(score_str)}</td></tr>"
        if not breakdown_html:
            breakdown_html = "<tr><td colspan='2'>Detailed breakdown not stored for this record.</td></tr>"

        # Factors HTML
        factors = risk_data.get("contributing_factors") or risk_data.get("factors") or []
        factors_html = "<ul>" + "".join(f"<li>{html.escape(str(f))}</li>" for f in factors) + "</ul>" if factors else "<p>None identified.</p>"

        # SHAP HTML (handles both [{'feature': ..., 'value': ...}] and [(feature, value)])
        shap_html = ""
        raw_shap_values = explanation.get("shap_values") or []
        normalized_shap = []
        for item in raw_shap_values:
            if isinstance(item, dict):
                feat = item.get("feature", item.get("name", "unknown"))
                val = float(item.get("value", 0.0) or 0.0)
                normalized_shap.append((str(feat), val))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                normalized_shap.append((str(item[0]), float(item[1] or 0.0)))

        if normalized_shap:
            max_val = max(abs(v) for _, v in normalized_shap) or 1.0

            shap_html += """<table>
                <thead><tr><th>Feature</th><th>Contribution Value</th><th>Impact</th></tr></thead><tbody>"""

            for feature, value in normalized_shap[:15]:
                direction = "positive" if value > 0 else "negative"
                width = min(abs(value) / max_val * 50, 50)

                shap_html += f"""
                <tr>
                    <td>{html.escape(feature)}</td>
                    <td>{value:.4f}</td>
                    <td>
                        <div class="shap-bar-container">
                            <div class="shap-axis"></div>
                            <div class="shap-bar {direction}" style="width: {width:.2f}%;"></div>
                        </div>
                    </td>
                </tr>
                """
            shap_html += "</tbody></table>"
        else:
            shap_html = "<p>Explainability data not available.</p>"

        # Threat Intel HTML
        if threat_intel:
            provider = html.escape(str(threat_intel.get("provider", "Unknown")))
            detections = threat_intel.get("detections", threat_intel.get("malicious_detections", threat_intel.get("positives", 0)))
            total = threat_intel.get("total_engines", threat_intel.get("total", 0))
            family = html.escape(str(threat_intel.get("malware_family") or "Unknown"))
            category = html.escape(str(threat_intel.get("malware_category") or "Unknown"))
            is_mock = bool(threat_intel.get("is_mock", False))
            mock_note = "<p><em>Note: Simulated threat intelligence data (configure VT_API_KEY for live VirusTotal lookups).</em></p>" if is_mock else ""
            ti_html = f"""
                {mock_note}
                <p><strong>Provider:</strong> {provider}</p>
                <p><strong>Detections:</strong> {html.escape(str(detections))} / {html.escape(str(total))}</p>
                <p><strong>Malware Family:</strong> {family}</p>
                <p><strong>Category:</strong> {category}</p>
            """
        else:
            ti_html = "<p>Threat intelligence data not available for this analysis.</p>"

        esc_analysis_id = html.escape(str(analysis_data.get("analysis_id", "N/A")))
        esc_timestamp = html.escape(str(analysis_data.get("timestamp", "N/A")))
        esc_filename = html.escape(str(analysis_data.get("filename", "N/A")))
        esc_size = html.escape(str(file_size_val))
        esc_sha256 = html.escape(str(sha256_val))
        esc_sha1 = html.escape(str(sha1_val))
        esc_md5 = html.escape(str(md5_val))
        esc_arch = html.escape(arch_val)
        esc_subsystem = html.escape(subsystem_val)
        esc_risk_level = html.escape(risk_level.upper())
        esc_rec = html.escape(str(risk_data.get("recommendation", "N/A")))

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>XMalGuard Analysis Report</title>
    {css}
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>XMalGuard Analysis Report</h1>
            <p>Analysis ID: {esc_analysis_id}</p>
            <p>Date: {esc_timestamp}</p>
        </div>

        <div class="section">
            <h2>File Information</h2>
            <table>
                <tbody>
                    <tr><th>Filename</th><td>{esc_filename}</td></tr>
                    <tr><th>File Size</th><td>{esc_size} bytes</td></tr>
                    <tr><th>SHA-256</th><td>{esc_sha256}</td></tr>
                    <tr><th>SHA-1</th><td>{esc_sha1}</td></tr>
                    <tr><th>MD5</th><td>{esc_md5}</td></tr>
                    <tr><th>Architecture</th><td>{esc_arch}</td></tr>
                    <tr><th>Subsystem</th><td>{esc_subsystem}</td></tr>
                </tbody>
            </table>
        </div>

        <div class="section">
            <h2>Malware Prediction &amp; Conformal Triage</h2>
            <p>
                <span class="badge {pred_badge_class}">{html.escape(pred_label)}</span>
                <strong style="margin-left: 15px;">Calibrated Confidence:</strong> {pred_conf:.2f}%
            </p>
            <p>Malicious Probability: {mal_prob:.2f}%{raw_prob_line} | Benign Probability: {ben_prob:.2f}%</p>
            {conformal_html}
        </div>

        <div class="section">
            <h2>Risk Assessment</h2>
            <p>
                <strong>Risk Score:</strong> {risk_score:.1f} / 100
                <span class="badge" style="background-color: {risk_color}; margin-left: 10px;">{esc_risk_level} RISK</span>
            </p>
            <h3>Score Breakdown</h3>
            <table>
                <thead><tr><th>Component</th><th>Score</th></tr></thead>
                <tbody>{breakdown_html}</tbody>
            </table>
            <h3>Contributing Factors</h3>
            {factors_html}
            <h3>Recommendation</h3>
            <p>{esc_rec}</p>
        </div>

        <div class="section">
            <h2>Explainable AI (SHAP Contributions)</h2>
            <p>Features driving the machine learning model's prediction. Red bars (positive) push towards malicious, blue bars (negative) push towards benign.</p>
            {shap_html}
        </div>

        <div class="section">
            <h2>Threat Intelligence</h2>
            {ti_html}
        </div>

        <div class="disclaimer">
            This report is generated by XMalGuard for educational and research purposes. Results should be validated through additional analysis. This tool performs static analysis only and does not execute files.
        </div>
    </div>
</body>
</html>
        """
        return html_content
