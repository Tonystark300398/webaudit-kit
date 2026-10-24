# Website Security Scanner - Web Application

A modern web-based security scanner that analyzes websites for security vulnerabilities including HTTPS, security headers, directory listing, and server version exposure.

## Features

- **HTTPS Check**: Verifies if website uses HTTPS encryption
- **Security Headers Analysis**: Checks for essential security headers (HSTS, CSP, X-Frame-Options, etc.)
- **Directory Listing Detection**: Identifies exposed directories
- **Server Version Detection**: Checks if server version is exposed
- **Security Score**: Calculates a 0-100% security score based on findings
- **Detailed Reports**: Provides warnings and recommendations for improvement

## Tech Stack

- **Backend**: FastAPI (Python)
- **Frontend**: Bootstrap 5 + JavaScript
- **Template Engine**: Jinja2
- **Server**: Uvicorn

## Installation

1. Create a virtual environment:
```bash
python -m venv venv
```

2. Activate the virtual environment:
```bash
# Windows
venv\Scripts\activate

# Linux/Mac
source venv/bin/activate
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

## Running the Web Application

Start the web server:
```bash
venv\Scripts\python.exe -m uvicorn web_app.app:app --host 0.0.0.0 --port 8000 --reload
```

The application will be available at `http://localhost:8000`

## Project Structure

```
Website-Scanner/
├── web_app/
│   ├── app.py              # Main FastAPI application
│   ├── routers/
│   │   ├── api.py          # API endpoints for scanning
│   │   └── scan.py         # Page routes
│   ├── templates/
│   │   ├── base.html       # Base template
│   │   ├── index.html      # Home page
│   │   └── scan.html       # Scan page
│   └── static/
│       └── css/
│           └── style.css   # Custom styles
├── src/
│   ├── core/
│   │   ├── basic_security_service.py   # Security checks
│   │   └── status_service.py          # Status checks
│   └── ...
└── requirements.txt
```

## API Endpoints

### POST /api/scan
Performs a security scan on the provided URL.

**Request Body:**
```json
{
  "url": "example.com"
}
```

**Response:**
```json
{
  "url": "http://example.com/",
  "online": true,
  "http_code": 200,
  "response_time": 73.7,
  "https": true,
  "headers": {...},
  "directory_listing": [],
  "server": "cloudflare",
  "score": 55.0,
  "total_points": 100,
  "achieved_points": 55,
  "security_checks": {...},
  "recommendations": [...],
  "warnings": [...],
  "timestamp": "21:05:44 21/10/2026"
}
```

## Security Score Calculation

The security score is calculated based on the following criteria:

- **HTTPS (30 points)**: Website uses HTTPS
- **Security Headers (40 points)**: 10 points each for HSTS, CSP, X-Frame-Options, X-Content-Type-Options
- **Directory Listing (15 points)**: Directory listing is disabled
- **Server Version (15 points)**: Server version is hidden

## Desktop vs Web App

This project includes both:
- **Desktop App**: PyQt5-based desktop application (run `python main.py`)
- **Web App**: FastAPI-based web application (run the web server as described above)

Both applications use the same core scanning services in `src/core/`.

## Development

To enable auto-reload during development:
```bash
venv\Scripts\python.exe -m uvicorn web_app.app:app --host 0.0.0.0 --port 8000 --reload
```

## Notes

- The web app currently uses synchronous requests. For production use, consider implementing WebSockets or Server-Sent Events (SSE) for real-time scan progress updates.
- The API returns detailed JSON responses that can be consumed by other applications.
- Static files are served from `web_app/static/` directory.
