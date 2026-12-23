import React from 'react';

function BatchDashboard({ batchResult, onNewAnalysis, onViewDetails }) {
  if (!batchResult || !batchResult.results) return null;

  const getVerdict = (r) => {
    const raw = String(r.triage_verdict || r.prediction || '').toUpperCase();
    if (r.is_uncertain === true || raw === 'UNCERTAIN') return 'UNCERTAIN';
    if (raw === 'MALICIOUS' || raw === '1' || raw === 'TRUE') return 'MALICIOUS';
    if (raw === 'BENIGN' || raw === '0' || raw === 'FALSE') return 'BENIGN';
    return raw || 'UNKNOWN';
  };

  const totalFiles = batchResult.total_files;
  const maliciousCount = batchResult.results.filter(r => getVerdict(r) === 'MALICIOUS').length;
  const benignCount = batchResult.results.filter(r => getVerdict(r) === 'BENIGN').length;
  const uncertainCount = batchResult.results.filter(r => getVerdict(r) === 'UNCERTAIN').length;
  const errorCount = batchResult.results.filter(r => !['MALICIOUS', 'BENIGN', 'UNCERTAIN'].includes(getVerdict(r))).length;

  return (
    <div className="card">
      <div className="flex justify-between items-center mb-4">
        <h2>Dataset Conformal Triage Dashboard</h2>
        <button className="btn-secondary" onClick={onNewAnalysis}>New Analysis</button>
      </div>

      <div className="grid gap-4 mb-4" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))' }}>
        <div style={{ background: '#f8f9fa', padding: '16px', borderRadius: '8px', textAlign: 'center', border: '1px solid #dee2e6' }}>
          <h3 style={{ margin: 0, fontSize: '2rem' }}>{totalFiles}</h3>
          <p style={{ margin: 0, color: 'var(--text-light)' }}>Total Files Scanned</p>
        </div>
        <div style={{ background: '#fff0f0', padding: '16px', borderRadius: '8px', textAlign: 'center', border: '1px solid #dc3545' }}>
          <h3 style={{ margin: 0, fontSize: '2rem', color: '#dc3545' }}>{maliciousCount}</h3>
          <p style={{ margin: 0, color: '#dc3545' }}>Auto-Quarantine (Malicious)</p>
        </div>
        <div style={{ background: '#f0fff0', padding: '16px', borderRadius: '8px', textAlign: 'center', border: '1px solid #28a745' }}>
          <h3 style={{ margin: 0, fontSize: '2rem', color: '#28a745' }}>{benignCount}</h3>
          <p style={{ margin: 0, color: '#28a745' }}>Auto-Allow (Benign)</p>
        </div>
        <div style={{ background: '#fffbeb', padding: '16px', borderRadius: '8px', textAlign: 'center', border: '1px solid #d97706' }}>
          <h3 style={{ margin: 0, fontSize: '2rem', color: '#b45309' }}>{uncertainCount}</h3>
          <p style={{ margin: 0, color: '#b45309' }}>Uncertain → Sandbox</p>
        </div>
      </div>

      {errorCount > 0 && (
        <div className="alert-error mb-4">
          Failed to process {errorCount} files in the dataset.
        </div>
      )}

      <div style={{ overflowX: 'auto' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.9rem' }}>
          <thead>
            <tr>
              <th style={{ padding: '12px', borderBottom: '2px solid #dee2e6', textAlign: 'left' }}>Filename</th>
              <th style={{ padding: '12px', borderBottom: '2px solid #dee2e6', textAlign: 'left' }}>Triage Verdict</th>
              <th style={{ padding: '12px', borderBottom: '2px solid #dee2e6', textAlign: 'left' }}>Cal. Confidence</th>
              <th style={{ padding: '12px', borderBottom: '2px solid #dee2e6', textAlign: 'left' }}>Risk Level</th>
              <th style={{ padding: '12px', borderBottom: '2px solid #dee2e6', textAlign: 'left' }}>Threat Type</th>
              <th style={{ padding: '12px', borderBottom: '2px solid #dee2e6', textAlign: 'left' }}>Family</th>
              <th style={{ padding: '12px', borderBottom: '2px solid #dee2e6', textAlign: 'left' }}>Top Indicator</th>
              <th style={{ padding: '12px', borderBottom: '2px solid #dee2e6', textAlign: 'left' }}>Action</th>
            </tr>
          </thead>
          <tbody>
            {batchResult.results.map((r, i) => {
              const verdict = getVerdict(r);
              const mal = verdict === 'MALICIOUS';
              const ben = verdict === 'BENIGN';
              const unc = verdict === 'UNCERTAIN';
              const badgeClass = mal ? 'badge-danger' : (ben ? 'badge-success' : (unc ? 'badge-uncertain' : 'badge-warning'));
              const rowBg = mal ? '#fff9f9' : (ben ? '#f9fff9' : (unc ? '#fffdf5' : '#fff'));

              return (
                <tr key={i} style={{ borderBottom: '1px solid #dee2e6', background: rowBg }}>
                  <td style={{ padding: '12px' }}><strong>{r.filename}</strong></td>
                  <td style={{ padding: '12px' }}>
                    <span className={`badge ${badgeClass}`}>
                      {verdict}
                    </span>
                  </td>
                  <td style={{ padding: '12px' }}>{(Number(r.confidence || 0) * 100).toFixed(1)}%</td>
                  <td style={{ padding: '12px' }}>{r.risk_level}</td>
                  <td style={{ padding: '12px', color: r.threat_type !== 'Clean' && r.threat_type !== 'Unknown' ? '#dc3545' : '#6c757d' }}>{r.threat_type}</td>
                  <td style={{ padding: '12px', color: r.malware_family !== 'None' && r.malware_family !== 'Unknown' ? '#dc3545' : '#6c757d' }}>{r.malware_family}</td>
                  <td style={{ padding: '12px', color: '#dc3545', fontSize: '0.85rem' }}>{r.top_malicious}</td>
                  <td style={{ padding: '12px' }}>
                    {r.analysis_id && (
                      <button
                        className="btn-secondary"
                        style={{ padding: '4px 8px', fontSize: '0.8rem' }}
                        onClick={() => onViewDetails(r.analysis_id)}
                      >
                        View Details
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default BatchDashboard;
