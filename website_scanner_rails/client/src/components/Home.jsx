import { Link } from 'react-router-dom';

function Home() {
  return (
    <div>
      <div className="hero-section text-center py-5">
        <div className="row justify-content-center">
          <div className="col-lg-8">
            <h1 className="display-4 fw-bold mb-4">
              <i className="bi bi-shield-check text-primary"></i>
              Website Security Scanner
            </h1>
            <p className="lead mb-4">
              Analyze your website's security posture with our comprehensive scanning tool.
              Check HTTPS, security headers, directory listing, and more.
            </p>
            <Link to="/scan" className="btn btn-primary btn-lg px-5">
              <i className="bi bi-search me-2"></i>Start Scanning
            </Link>
          </div>
        </div>
      </div>

      <div className="features-section py-5">
        <div className="row">
          <div className="col-md-4 mb-4">
            <div className="card h-100 border-0 shadow-sm">
              <div className="card-body text-center">
                <div className="feature-icon mb-3">
                  <i className="bi bi-lock-fill text-success" style={{fontSize: '3rem'}}></i>
                </div>
                <h5 className="card-title">HTTPS Check</h5>
                <p className="card-text">Verify if your website uses HTTPS encryption for secure data transmission.</p>
              </div>
            </div>
          </div>
          <div className="col-md-4 mb-4">
            <div className="card h-100 border-0 shadow-sm">
              <div className="card-body text-center">
                <div className="feature-icon mb-3">
                  <i className="bi bi-file-earmark-text text-info" style={{fontSize: '3rem'}}></i>
                </div>
                <h5 className="card-title">Security Headers</h5>
                <p className="card-text">Analyze essential security headers like HSTS, CSP, X-Frame-Options, and more.</p>
              </div>
            </div>
          </div>
          <div className="col-md-4 mb-4">
            <div className="card h-100 border-0 shadow-sm">
              <div className="card-body text-center">
                <div className="feature-icon mb-3">
                  <i className="bi bi-folder-x text-warning" style={{fontSize: '3rem'}}></i>
                </div>
                <h5 className="card-title">Directory Listing</h5>
                <p className="card-text">Detect exposed directories that could reveal sensitive information.</p>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="how-it-works py-5 bg-light rounded">
        <h2 className="text-center mb-4">How It Works</h2>
        <div className="row">
          <div className="col-md-4 mb-3">
            <div className="d-flex align-items-start">
              <div className="step-number bg-primary text-white rounded-circle d-flex align-items-center justify-content-center me-3" style={{width: '50px', height: '50px', fontSize: '1.5rem', fontWeight: 'bold'}}>1</div>
              <div>
                <h5>Enter URL</h5>
                <p className="text-muted">Input your website URL to begin the security analysis.</p>
              </div>
            </div>
          </div>
          <div className="col-md-4 mb-3">
            <div className="d-flex align-items-start">
              <div className="step-number bg-primary text-white rounded-circle d-flex align-items-center justify-content-center me-3" style={{width: '50px', height: '50px', fontSize: '1.5rem', fontWeight: 'bold'}}>2</div>
              <div>
                <h5>Automated Scan</h5>
                <p className="text-muted">Our tool performs multiple security checks automatically.</p>
              </div>
            </div>
          </div>
          <div className="col-md-4 mb-3">
            <div className="d-flex align-items-start">
              <div className="step-number bg-primary text-white rounded-circle d-flex align-items-center justify-content-center me-3" style={{width: '50px', height: '50px', fontSize: '1.5rem', fontWeight: 'bold'}}>3</div>
              <div>
                <h5>View Results</h5>
                <p className="text-muted">Get detailed security score, recommendations, and warnings.</p>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Home;
