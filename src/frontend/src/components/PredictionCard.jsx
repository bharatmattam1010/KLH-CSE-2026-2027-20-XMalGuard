import React from 'react';

function PredictionCard({ prediction }) {
  if (!prediction) return null;

  const rawLabel = typeof prediction === 'string'
    ? prediction
    : (prediction.triage_verdict || prediction.prediction || 'benign');
  const norm = String(rawLabel).toLowerCase();

  const isUncertain = prediction.is_uncertain === true || norm === 'uncertain';
  const isMalicious = !isUncertain && (prediction.is_malicious === true || norm === 'malicious');

  const label = isUncertain ? 'UNCERTAIN' : (isMalicious ? 'MALICIOUS' : 'BENIGN');
  const triageAction = prediction.triage_action || (
    isUncertain ? 'Escalate to Dynamic Sandbox' : (isMalicious ? 'Auto-Quarantine' : 'Auto-Allow')
  );

  const confidence = (Number(prediction.confidence || 0) * 100).toFixed(1);

  const malProb = prediction.probabilities?.malicious !== undefined
    ? Number(prediction.probabilities.malicious)
    : (prediction.malicious_probability !== undefined
        ? Number(prediction.malicious_probability)
        : (isMalicious ? Number(prediction.confidence || 0) : 1 - Number(prediction.confidence || 0)));

  const benProb = prediction.probabilities?.benign !== undefined
    ? Number(prediction.probabilities.benign)
    : (prediction.benign_probability !== undefined
        ? Number(prediction.benign_probability)
        : 1 - malProb);

  const rawMalProb = prediction.raw_malicious_probability !== undefined
    ? Number(prediction.raw_malicious_probability)
    : null;

  const conformal = prediction.conformal || null;
  const predSet = Array.isArray(prediction.prediction_set)
    ? prediction.prediction_set
    : (conformal?.prediction_set || [label.toLowerCase()]);

  const bgColor = isUncertain ? 'var(--uncertain)' : (isMalicious ? 'var(--critical)' : 'var(--success)');
  const setDisplay = predSet.length > 0
    ? `{ ${predSet.map(s => String(s).toUpperCase()).join(', ')} }`
    : '∅ (Out-of-Distribution)';

  return (
    <div
      className="card"
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        backgroundColor: bgColor,
        color: 'white',
        textAlign: 'center',
      }}
    >
      <h3 style={{ textTransform: 'uppercase', letterSpacing: '2px', opacity: 0.9, margin: 0 }}>
        Conformal Triage Verdict
      </h3>
      <div style={{ fontSize: '2.8rem', fontWeight: 'bold', margin: '12px 0 4px' }}>{label}</div>
      <div
        style={{
          backgroundColor: 'rgba(255,255,255,0.22)',
          padding: '4px 12px',
          borderRadius: '999px',
          fontSize: '0.85rem',
          fontWeight: 600,
          marginBottom: '14px',
        }}
      >
        Action: {triageAction}
      </div>

      <div style={{ width: '100%', maxWidth: '300px', backgroundColor: 'rgba(255,255,255,0.2)', borderRadius: '8px', height: '12px', overflow: 'hidden', margin: '4px 0' }}>
        <div style={{ width: `${Math.min(100, Math.max(0, Number(confidence)))}%`, backgroundColor: 'white', height: '100%' }}></div>
      </div>
      <p style={{ fontSize: '1.1rem', fontWeight: '500', margin: '6px 0' }}>
        {confidence}% Calibrated Confidence
      </p>

      <div style={{ display: 'flex', gap: '16px', flexWrap: 'wrap', justifyContent: 'center', marginTop: '10px', fontSize: '0.88rem', opacity: 0.95 }}>
        <span>Malicious: {(malProb * 100).toFixed(1)}%</span>
        <span>Benign: {(benProb * 100).toFixed(1)}%</span>
        {rawMalProb !== null && (
          <span style={{ opacity: 0.85 }}>(Raw RF: {(rawMalProb * 100).toFixed(1)}%)</span>
        )}
      </div>

      {conformal && (
        <div
          style={{
            marginTop: '14px',
            padding: '10px 14px',
            borderRadius: '8px',
            backgroundColor: 'rgba(0,0,0,0.18)',
            fontSize: '0.82rem',
            width: '100%',
            maxWidth: '380px',
          }}
        >
          <div><strong>Prediction Set C(x):</strong> {setDisplay}</div>
          <div style={{ marginTop: '4px', opacity: 0.92 }}>
            Calibration: {conformal.calibration_method} · α<sub>b</sub>={(conformal.alpha_benign * 100).toFixed(1)}% · α<sub>m</sub>={(conformal.alpha_malicious * 100).toFixed(1)}%
          </div>
          {conformal.p_value_benign !== null && conformal.p_value_malicious !== null && (
            <div style={{ marginTop: '4px', opacity: 0.92 }}>
              Conformal p-values → Benign: {conformal.p_value_benign.toFixed(3)} · Malicious: {conformal.p_value_malicious.toFixed(3)}
            </div>
          )}
        </div>
      )}

      {prediction.heuristic_override && (
        <div style={{ marginTop: '10px', fontSize: '0.78rem', opacity: 0.9 }}>
          * Escalated by composite heuristic risk rule (UPX + extreme entropy / HIGH-CRITICAL risk).
        </div>
      )}
    </div>
  );
}

export default PredictionCard;
