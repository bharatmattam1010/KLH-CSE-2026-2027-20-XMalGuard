import React, { useState, useRef } from 'react';
import { api } from '../services/api';

function formatFileSize(bytes) {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
  }
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

function FileUpload({ onAnalysisComplete, onBatchAnalysisComplete }) {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(null);
  const [error, setError] = useState('');
  const [isDragOver, setIsDragOver] = useState(false);
  const fileInputRef = useRef(null);

  const handleFileChange = (e) => {
    const selected = e.target.files[0];
    validateAndSetFile(selected);
  };

  const validateAndSetFile = (selected) => {
    setError('');
    setUploadProgress(null);
    if (!selected) return;

    if (!selected.name.match(/\.(exe|dll|zip)$/i)) {
      setError('Invalid file type. Please upload an .exe, .dll, or .zip dataset file.');
      return;
    }

    const isZip = /\.zip$/i.test(selected.name);
    const maxBytes = isZip
      ? 20 * 1024 * 1024 * 1024 // 20 GB for batch dataset ZIPs
      : 50 * 1024 * 1024;       // 50 MB for single PE files
    if (selected.size > maxBytes) {
      setError(`File is too large. Maximum size is ${isZip ? '20 GB for .zip archives' : '50 MB for .exe/.dll files'}.`);
      return;
    }

    setFile(selected);
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragOver(true);
  };

  const handleDragLeave = () => {
    setIsDragOver(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      validateAndSetFile(e.dataTransfer.files[0]);
    }
  };

  const handleAnalyze = async () => {
    if (!file) return;
    setLoading(true);
    setError('');
    setUploadProgress(null);

    try {
      if (file.name.match(/\.zip$/i)) {
        setUploadProgress(0);
        const result = await api.analyzeBatch(file, (pct) => setUploadProgress(pct));
        if (onBatchAnalysisComplete) {
          onBatchAnalysisComplete(result);
        }
      } else {
        const result = await api.analyzeFile(file);
        onAnalysisComplete(result);
      }
    } catch (err) {
      console.error(err);
      setError(err.response?.data?.detail || 'An error occurred during analysis. Make sure the backend API is running.');
    } finally {
      setLoading(false);
      setUploadProgress(null);
    }
  };

  return (
    <div className="card">
      <h2 className="mb-4">Upload File or Dataset for Analysis</h2>

      {error && <div className="alert-error">{error}</div>}

      <div
        className={`upload-area ${isDragOver ? 'dragover' : ''}`}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
      >
        <div className="flex flex-col items-center gap-4">
          <span style={{fontSize: '3rem'}}>📁</span>
          <h3>Drag and drop your file here</h3>
          <p className="text-light">or</p>
          <input
            type="file"
            ref={fileInputRef}
            onChange={handleFileChange}
            style={{display: 'none'}}
            accept=".exe,.dll,.zip"
          />
          <button
            className="btn-primary"
            onClick={() => fileInputRef.current.click()}
            disabled={loading}
          >
            Browse Files
          </button>
          <p style={{fontSize: '0.85em', color: 'var(--text-light)'}}>Supported formats: .exe, .dll (max 50 MB), or .zip (max 20 GB)</p>
        </div>
      </div>

      {file && (
        <div className="mt-4" style={{background: '#f8f9fa', padding: '16px', borderRadius: '8px'}}>
          <div className="flex items-center justify-between">
            <div>
              <strong>Selected File: </strong> {file.name} ({formatFileSize(file.size)})
              {file.name.match(/\.zip$/i) && <span style={{display: 'block', color: 'var(--accent)', fontSize: '0.9em', marginTop: '4px'}}>Batch dataset ZIP detected (supports ZIP64 up to 20 GB).</span>}
            </div>
            <button
              className="btn-primary"
              onClick={handleAnalyze}
              disabled={loading}
            >
              {loading
                ? (uploadProgress !== null && uploadProgress < 100
                    ? `Uploading... ${uploadProgress}%`
                    : 'Analyzing... This may take a moment.')
                : 'Analyze'}
            </button>
          </div>
          {loading && uploadProgress !== null && (
            <div style={{marginTop: '12px'}}>
              <div style={{width: '100%', backgroundColor: 'var(--border)', height: '8px', borderRadius: '4px', overflow: 'hidden'}}>
                <div style={{width: `${uploadProgress}%`, backgroundColor: 'var(--accent)', height: '100%', transition: 'width 0.2s'}}></div>
              </div>
              <p className="text-light" style={{fontSize: '0.85em', marginTop: '4px'}}>
                {uploadProgress < 100 ? `Uploading dataset: ${uploadProgress}%` : 'Upload complete — scanning archive...'}
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default FileUpload;
