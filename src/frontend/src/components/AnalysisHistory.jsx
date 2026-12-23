import React, { useState, useEffect } from 'react';
import { api } from '../services/api';

function AnalysisHistory({ onViewAnalysis }) {
  const [history, setHistory] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [loadingDetailId, setLoadingDetailId] = useState(null);
  const [error, setError] = useState('');
  const [page, setPage] = useState(0);
  const limit = 10;

  const fetchHistory = async () => {
    setLoading(true);
    setError('');
    try {
      const { items, total } = await api.getHistoryWithCount(page * limit, limit);
      setHistory(items);
      setTotalCount(total);
    } catch (err) {
      console.error(err);
      setError('Failed to load history');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, [page]);

  const handleRowClick = async (record) => {
    setError('');
    setLoadingDetailId(record.id);
    try {
      const fullRecord = await api.getAnalysis(record.id);
      onViewAnalysis(fullRecord);
    } catch (err) {
      console.error(err);
      setError('Failed to load full analysis details for this record.');
    } finally {
      setLoadingDetailId(null);
    }
  };

  const handleDelete = async (id, e) => {
    e.stopPropagation();
    if (!window.confirm('Are you sure you want to delete this analysis record?')) return;

    try {
      await api.deleteAnalysis(id);
      if (history.length === 1 && page > 0) {
        setPage(p => p - 1);
      } else {
        fetchHistory();
      }
    } catch (err) {
      console.error(err);
      setError('Failed to delete record.');
    }
  };

  const truncate = (str, len = 12) => {
    if (!str) return '';
    return str.length > len ? str.substring(0, len) + '...' : str;
  };

  const getBadgeClass = (lvl) => {
    switch (lvl?.toLowerCase()) {
      case 'low': return 'badge-low';
      case 'medium': return 'badge-medium';
      case 'high': return 'badge-high';
      case 'critical': return 'badge-critical';
      default: return 'badge-medium';
    }
  };

  const getVerdict = (record) => {
    if (!record) return 'BENIGN';
    if (record.prediction?.is_uncertain === true) return 'UNCERTAIN';
    if (typeof record.prediction?.triage_verdict === 'string') return record.prediction.triage_verdict.toUpperCase();
    if (record.prediction?.is_malicious === true) return 'MALICIOUS';
    if (typeof record.prediction === 'string') return record.prediction.toUpperCase();
    if (typeof record.prediction?.prediction === 'string') return record.prediction.prediction.toUpperCase();
    return 'BENIGN';
  };

  const getConfidence = (record) => {
    const c = record.prediction?.confidence ?? record.confidence ?? 0;
    return (Number(c) * 100).toFixed(0);
  };

  if (loading && history.length === 0) return <div>Loading history...</div>;

  const maliciousCount = history.filter(r => getVerdict(r) === 'MALICIOUS').length;
  const uncertainCount = history.filter(r => getVerdict(r) === 'UNCERTAIN').length;
  const benignCount = history.filter(r => getVerdict(r) === 'BENIGN').length;
  const totalPages = Math.max(1, Math.ceil(totalCount / limit));

  return (
    <div className="card">
      <h2 className="mb-4">Analysis History</h2>
      {error && <div className="alert-error">{error}</div>}

      {history.length === 0 ? (
        <p className="text-light">No analysis history found. Upload a PE file to get started.</p>
      ) : (
        <>
          <div style={{ display: 'flex', gap: '15px', marginBottom: '20px', flexWrap: 'wrap' }}>
            <div style={{ flex: 1, minWidth: '120px', padding: '15px', background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: '8px', textAlign: 'center' }}>
              <div style={{ fontSize: '24px', fontWeight: 'bold', color: 'var(--primary)' }}>{totalCount}</div>
              <div style={{ fontSize: '12px', color: 'var(--text-light)', textTransform: 'uppercase' }}>Total Scans</div>
            </div>
            <div style={{ flex: 1, minWidth: '120px', padding: '15px', background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: '8px', textAlign: 'center' }}>
              <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#dc3545' }}>
                {maliciousCount}
              </div>
              <div style={{ fontSize: '12px', color: 'var(--text-light)', textTransform: 'uppercase' }}>Malicious (This Page)</div>
            </div>
            <div style={{ flex: 1, minWidth: '120px', padding: '15px', background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: '8px', textAlign: 'center' }}>
              <div style={{ fontSize: '24px', fontWeight: 'bold', color: 'var(--uncertain)' }}>
                {uncertainCount}
              </div>
              <div style={{ fontSize: '12px', color: 'var(--text-light)', textTransform: 'uppercase' }}>Uncertain (This Page)</div>
            </div>
            <div style={{ flex: 1, minWidth: '120px', padding: '15px', background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: '8px', textAlign: 'center' }}>
              <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#28a745' }}>
                {benignCount}
              </div>
              <div style={{ fontSize: '12px', color: 'var(--text-light)', textTransform: 'uppercase' }}>Benign (This Page)</div>
            </div>
            <div style={{ flex: 1, minWidth: '120px', padding: '15px', background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: '8px', textAlign: 'center' }}>
              <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#fd7e14' }}>
                {history.filter(r => (r.risk_assessment?.level === 'HIGH' || r.risk_assessment?.level === 'CRITICAL' || r.risk_level === 'HIGH' || r.risk_level === 'CRITICAL')).length}
              </div>
              <div style={{ fontSize: '12px', color: 'var(--text-light)', textTransform: 'uppercase' }}>High/Critical (This Page)</div>
            </div>
          </div>

          <div style={{overflowX: 'auto'}}>
          <table>
            <thead>
              <tr>
                <th>Filename</th>
                <th>SHA-256</th>
                <th>Date</th>
                <th>Verdict</th>
                <th>Risk Score</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {history.map((record) => {
                const verdict = getVerdict(record);
                const isMal = verdict === 'MALICIOUS';
                const isUnc = verdict === 'UNCERTAIN';
                const filename = record.file_info?.filename || record.filename || 'Unknown';
                const sha = record.file_info?.hashes?.sha256 || record.sha256 || '';
                const dateStr = record.created_at || record.timestamp || '';
                const riskLevel = record.risk_assessment?.level || record.risk_level || (isMal ? 'CRITICAL' : 'LOW');
                const riskScore = record.risk_assessment?.score ?? record.risk_score ?? (isMal ? 75 : 10);
                const verdictBadge = isUnc ? 'badge-uncertain' : (isMal ? 'badge-critical' : 'badge-low');

                return (
                  <tr
                    key={record.id}
                    onClick={() => handleRowClick(record)}
                    style={{cursor: 'pointer', opacity: loadingDetailId === record.id ? 0.6 : 1}}
                  >
                    <td style={{fontWeight: '500'}}>{filename}</td>
                    <td style={{fontFamily: 'monospace'}}>{truncate(sha)}</td>
                    <td>{dateStr ? new Date(dateStr).toLocaleString() : 'N/A'}</td>
                    <td>
                      <span className={`badge ${verdictBadge}`}>
                        {verdict} ({getConfidence(record)}%)
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${getBadgeClass(riskLevel)}`}>
                        {Number(riskScore).toFixed(0)} - {riskLevel}
                      </span>
                    </td>
                    <td>
                      <button
                        className="btn-danger"
                        style={{padding: '4px 8px', fontSize: '0.8rem'}}
                        onClick={(e) => handleDelete(record.id, e)}
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          </div>

          <div className="flex justify-between items-center mt-4">
            <span className="text-light" style={{fontSize: '0.9rem'}}>
              Page {page + 1} of {totalPages} ({totalCount} total records)
            </span>
            <div className="flex gap-2">
              <button
                className="btn-secondary"
                disabled={page === 0 || loading}
                onClick={() => setPage(p => Math.max(0, p - 1))}
              >
                ← Previous
              </button>
              <button
                className="btn-secondary"
                disabled={(page + 1) * limit >= totalCount || loading}
                onClick={() => setPage(p => p + 1)}
              >
                Next →
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export default AnalysisHistory;
