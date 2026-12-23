import React, { Suspense, lazy, useState } from 'react';
import FileInfo from './FileInfo';
import PredictionCard from './PredictionCard';
import RiskAssessment from './RiskAssessment';
import StaticFeatures from './StaticFeatures';
import ThreatIntelligence from './ThreatIntelligence';
import { api } from '../services/api';

const ShapExplanation = lazy(() => import('./ShapExplanation'));

function AnalysisResult({ result, onNewAnalysis, onBack }) {
  const [reportError, setReportError] = useState('');
  const [downloading, setDownloading] = useState(false);

  if (!result) return <div>No result data available.</div>;

  const handleDownloadReport = async () => {
    setReportError('');
    setDownloading(true);
    try {
      const id = result.id || result.analysis_id;
      const blob = await api.getReport(id);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `report_${result.filename || id}.html`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => window.URL.revokeObjectURL(url), 1000);
    } catch (err) {
      console.error("Failed to download report", err);
      setReportError(err.response?.data?.detail || 'Failed to generate or download the report. Please try again.');
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex justify-between items-center mb-2">
        <h2>Analysis Results</h2>
        <div className="flex gap-4">
          {onBack && <button onClick={onBack} style={{border: '1px solid var(--border)'}}>← Back</button>}
          <button className="btn-primary" onClick={handleDownloadReport} disabled={downloading}>
            {downloading ? 'Downloading...' : 'Download Report'}
          </button>
          <button onClick={onNewAnalysis} style={{border: '1px solid var(--border)'}}>New Analysis</button>
        </div>
      </div>

      {reportError && <div className="alert-error">{reportError}</div>}

      <div className="grid grid-cols-2">
        <PredictionCard prediction={result.prediction} />
        <RiskAssessment assessment={result.risk_assessment} />
      </div>

      <FileInfo info={result.file_info} />

      <ThreatIntelligence threatIntel={result.threat_intelligence} />

      <StaticFeatures features={result.static_features} />

      <Suspense fallback={<div className="card">Loading SHAP visualization...</div>}>
        <ShapExplanation explanation={result.explanation} />
      </Suspense>
    </div>
  );
}

export default AnalysisResult;
