import React, { useState } from 'react';
import Header from './components/Header';
import FileUpload from './components/FileUpload';
import AnalysisResult from './components/AnalysisResult';
import AnalysisHistory from './components/AnalysisHistory';
import BatchDashboard from './components/BatchDashboard';
import { api } from './services/api';

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, message: error?.message || 'An unexpected UI error occurred.' };
  }

  componentDidCatch(error, info) {
    console.error('UI ErrorBoundary caught error:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="container mt-4">
          <div className="card">
            <h2 className="mb-2">Something went wrong</h2>
            <p className="alert-error">{this.state.message}</p>
            <button
              className="btn-primary"
              onClick={() => {
                this.setState({ hasError: false, message: '' });
                if (this.props.onReset) this.props.onReset();
              }}
            >
              Return to Home
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function App() {
  const [currentView, setCurrentView] = useState('upload'); // 'upload' | 'result' | 'history' | 'batch_result'
  const [previousView, setPreviousView] = useState(null);
  const [analysisResult, setAnalysisResult] = useState(null);
  const [batchResult, setBatchResult] = useState(null);
  const [detailError, setDetailError] = useState('');

  const handleNavigate = (view) => {
    setDetailError('');
    setCurrentView(view);
  };

  const handleAnalysisComplete = (result, sourceView = null) => {
    setDetailError('');
    setPreviousView(sourceView);
    setAnalysisResult(result);
    setCurrentView('result');
  };

  const handleBatchAnalysisComplete = (result) => {
    setDetailError('');
    setBatchResult(result);
    setCurrentView('batch_result');
  };

  const handleViewAnalysisDetails = async (id) => {
    setDetailError('');
    try {
      const result = await api.getAnalysis(id);
      handleAnalysisComplete(result, currentView);
    } catch (err) {
      console.error("Failed to load analysis details", err);
      setDetailError(err.response?.data?.detail || 'Failed to load analysis details.');
    }
  };

  return (
    <div className="app-container">
      <Header currentView={currentView} onNavigate={handleNavigate} />
      <main className="container mt-4">
        {detailError && <div className="alert-error">{detailError}</div>}
        <ErrorBoundary onReset={() => setCurrentView('upload')}>
          {currentView === 'upload' && (
            <FileUpload
              onAnalysisComplete={(res) => handleAnalysisComplete(res, null)}
              onBatchAnalysisComplete={handleBatchAnalysisComplete}
            />
          )}
          {currentView === 'result' && (
            <AnalysisResult
              result={analysisResult}
              onNewAnalysis={() => handleNavigate('upload')}
              onBack={previousView ? () => handleNavigate(previousView) : null}
            />
          )}
          {currentView === 'batch_result' && (
            <BatchDashboard
              batchResult={batchResult}
              onNewAnalysis={() => handleNavigate('upload')}
              onViewDetails={handleViewAnalysisDetails}
            />
          )}
          {currentView === 'history' && (
            <AnalysisHistory onViewAnalysis={(res) => handleAnalysisComplete(res, 'history')} />
          )}
        </ErrorBoundary>
      </main>
    </div>
  );
}

export default App;
