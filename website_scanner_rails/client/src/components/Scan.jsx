import { useState } from 'react';
import axios from 'axios';

function Scan() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [results, setResults] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    setResults(null);

    try {
      const response = await axios.post('http://localhost:3000/api/scan', { url });
      setResults(response.data);
    } catch (err) {
      setError(err.response?.data?.error || 'Scan failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const resetScan = () => {
    setUrl('');
    setResults(null);
    setError(null);
  };

  const getScoreClass = (score) => {
    if (score >= 70) return 'score-high';
    if (score >= 40) return 'score-medium';
    return 'score-low';
  };

  return (
    <div className="row">
      <div className="col-lg-8 mx-auto">
        <div className="card shadow mb-4">
          <div className="card-body p-4">
            <h2 className="card-title text-center mb-4">
              <i className="bi bi-search text-primary"></i> Website Security Scanner
            </h2>

            <form onSubmit={handleScan}>
              <div className="mb-3">
                <label htmlFor="url" className="form-label fw-bold">Website URL</label>
                <div className="input-group input-group-lg">
                  <span className="input-group-text">
                    <i className="bi bi-globe"></i>
                  </span>
                  <input
                    type="text"
                    className="form-control"
                    id="url"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder="example.com or https://example.com"
                    required
                  />
                </div>
                <div className="form-text">Enter the website URL you want to scan for security issues.</div>
              </div>

              <div className="d-grid">
                <button type="submit" className="btn btn-primary btn-lg" disabled={loading}>
                  <i className="bi bi-shield-check me-2"></i>
                  {loading ? 'Scanning...' : 'Start Security Scan'}
                </button>
              </div>
            </form>

            {loading && (
              <div className="text-center py-5">
                <div className="spinner-border text-primary" role="status" style={{width: '3rem', height: '3rem'}}>
                  <span className="visually-hidden">Loading...</span>
                </div>
                <p className="mt-3 fw-bold">Scanning website... Please wait.</p>
              </div>
            )}

            {error && (
              <div className="alert alert-danger mt-3">
                {error}
              </div>
            )}
          </div>
        </div>

        {results && (
          <div className="results-section">
            {/* Security Score Card */}
            <div className="card shadow mb-4">
              <div className="card-body p-4">
                <h4 className="card-title text-center mb-4">
                  <i className="bi bi-award text-warning"></i> Security Score
                </h4>
                <div className={`score-circle ${getScoreClass(results.score)}`}>
                  {results.score}%
                </div>
                <p className="text-center mt-3">
                  <span className="fw-bold">{results.achieved_points}</span> / <span>{results.total_points}</span> points
                </p>
                <p className="text-center text-muted">Scanned at: {results.timestamp}</p>
              </div>
            </div>

            {/* Status Information */}
            <div className="card shadow mb-4">
              <div className="card-body p-4">
                <h5 className="card-title mb-3">
                  <i className="bi bi-info-circle text-info"></i> Website Status
                </h5>
                <div className="row">
                  <div className="col-md-6 mb-3">
                    <strong>URL:</strong> <span>{results.url}</span>
                  </div>
                  <div className="col-md-6 mb-3">
                    <strong>Status:</strong>
                    <span className={`badge ${results.online ? 'bg-success' : 'bg-danger'}`}>
                      {results.online ? 'Online' : 'Offline'}
                    </span>
                  </div>
                  <div className="col-md-6 mb-3">
                    <strong>HTTP Code:</strong> <span>{results.http_code}</span>
                  </div>
                  <div className="col-md-6 mb-3">
                    <strong>Response Time:</strong> <span>{results.response_time}</span> ms
                  </div>
                </div>
              </div>
            </div>

            {/* Security Checks */}
            <div className="card shadow mb-4">
              <div className="card-body p-4">
                <h5 className="card-title mb-3">
                  <i className="bi bi-shield-check text-success"></i> Security Checks
                </h5>
                {Object.entries(results.security_checks).map(([key, value]) => (
                  <div key={key} className={`security-check ${value ? 'check-pass' : 'check-fail'}`}>
                    <i className={`bi ${value ? 'bi-check-circle-fill' : 'bi-x-circle-fill'} me-2`}></i>
                    {key.replace(/_/g, ' ').toUpperCase()}
                  </div>
                ))}
              </div>
            </div>

            {/* Security Headers */}
            <div className="card shadow mb-4">
              <div className="card-body p-4">
                <h5 className="card-title mb-3">
                  <i className="bi bi-file-earmark-text text-info"></i> Security Headers
                </h5>
                <div className="table-responsive">
                  <table className="table table-striped">
                    <thead>
                      <tr>
                        <th>Header</th>
                        <th>Status</th>
                        <th>Value</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(results.headers).slice(0, 6).map(([header, value]) => (
                        <tr key={header}>
                          <td><code>{header}</code></td>
                          <td>
                            <span className={`badge ${value ? 'bg-success' : 'bg-danger'}`}>
                              {value ? 'Present' : 'Missing'}
                            </span>
                          </td>
                          <td><code>{value || 'N/A'}</code></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            {/* Warnings */}
            <div className="card shadow mb-4">
              <div className="card-body p-4">
                <h5 className="card-title mb-3">
                  <i className="bi bi-exclamation-triangle text-warning"></i> Security Warnings
                </h5>
                <ul className="list-group">
                  {results.warnings.map((warning, index) => (
                    <li key={index} className="list-group-item list-group-item-warning">
                      {warning}
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            {/* Recommendations */}
            <div className="card shadow mb-4">
              <div className="card-body p-4">
                <h5 className="card-title mb-3">
                  <i className="bi bi-lightbulb text-primary"></i> Recommendations
                </h5>
                <ul className="list-group">
                  {results.recommendations.map((rec, index) => (
                    <li key={index} className="list-group-item list-group-item-info">
                      {rec}
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            {/* Directory Listing */}
            {results.directory_listing && results.directory_listing.length > 0 && (
              <div className="card shadow mb-4">
                <div className="card-body p-4">
                  <h5 className="card-title mb-3">
                    <i className="bi bi-folder-x text-danger"></i> Exposed Directories
                  </h5>
                  <ul className="list-group">
                    {results.directory_listing.map((dir, index) => (
                      <li key={index} className="list-group-item list-group-item-danger">
                        <a href={dir} target="_blank" rel="noopener noreferrer">{dir}</a>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}

            {/* Server Information */}
            <div className="card shadow mb-4">
              <div className="card-body p-4">
                <h5 className="card-title mb-3">
                  <i className="bi bi-server text-secondary"></i> Server Information
                </h5>
                <p><strong>Server:</strong> <span>{results.server || 'Not detected'}</span></p>
              </div>
            </div>

            {/* Scan Again Button */}
            <div className="d-grid">
              <button className="btn btn-outline-primary btn-lg" onClick={resetScan}>
                <i className="bi bi-arrow-clockwise me-2"></i>Scan Another Website
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default Scan;
