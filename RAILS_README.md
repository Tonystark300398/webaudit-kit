# Website Security Scanner - Ruby on Rails + React

A modern web-based security scanner built with Ruby on Rails API backend and React frontend. Analyzes websites for security vulnerabilities including HTTPS, security headers, directory listing, and server version exposure.

## Tech Stack

### Backend
- **Ruby**: 4.0.9
- **Rails**: 8.1.4 (API mode)
- **HTTParty**: For making HTTP requests
- **SQLite**: Database (default)

### Frontend
- **React**: Built with Vite
- **Bootstrap 5**: UI framework
- **React Router**: Client-side routing
- **Axios**: HTTP client

## Project Structure

```
website_scanner_rails/
├── app/
│   ├── controllers/
│   │   └── scans_controller.rb    # API endpoint for scanning
│   └── services/
│       └── security_scanner.rb     # Security scanning logic
├── client/                        # React frontend
│   ├── src/
│   │   ├── components/
│   │   │   ├── Home.jsx           # Home page
│   │   │   └── Scan.jsx           # Scan page
│   │   ├── App.jsx                # Main app component
│   │   └── App.css                # Global styles
│   └── package.json
├── config/
│   ├── routes.rb                  # API routes
│   └── initializers/
│       └── cors.rb                # CORS configuration
└── Gemfile                        # Ruby dependencies
```

## Installation

### Prerequisites
- Ruby 4.0.9 or higher
- Rails 8.1.4
- Node.js v24.22.1 or higher
- npm

### Backend Setup

1. Navigate to the Rails directory:
```bash
cd website_scanner_rails
```

2. Install dependencies:
```bash
bundle install
```

3. Start the Rails server:
```bash
rails server
```

The API will be available at `http://localhost:3000`

### Frontend Setup

1. Navigate to the client directory:
```bash
cd client
```

2. Install dependencies:
```bash
npm install
```

3. Start the React development server:
```bash
npm run dev
```

The frontend will be available at `http://localhost:5173`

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
  "response_time": 84.0,
  "https": true,
  "headers": {...},
  "directory_listing": [],
  "server": "cloudflare",
  "score": 55.0,
  "total_points": 100,
  "achieved_points": 55,
  "security_checks": {
    "https": true,
    "hsts": false,
    "xframe": false,
    "xcontent": false,
    "csp": false,
    "directory": true,
    "server": false
  },
  "recommendations": [...],
  "warnings": [...],
  "timestamp": "15:30:26 24/10/2026"
}
```

## Security Scanning Features

The Ruby implementation includes:

1. **HTTPS Check**: Verifies if website uses HTTPS encryption
2. **Security Headers Analysis**: Checks for essential security headers:
   - Strict-Transport-Security (HSTS)
   - Content-Security-Policy (CSP)
   - X-Frame-Options
   - X-Content-Type-Options
   - Referrer-Policy
   - Permissions-Policy
3. **Directory Listing Detection**: Identifies exposed directories
4. **Server Version Detection**: Checks if server version is exposed
5. **Security Score Calculation**: 0-100% based on findings
6. **Detailed Reports**: Provides warnings and recommendations

## Security Score Calculation

- **HTTPS (30 points)**: Website uses HTTPS
- **Security Headers (40 points)**: 10 points each for HSTS, CSP, X-Frame-Options, X-Content-Type-Options
- **Directory Listing (15 points)**: Directory listing is disabled
- **Server Version (15 points)**: Server version is hidden

## Development

### Running Both Servers

Terminal 1 (Rails API):
```bash
cd website_scanner_rails
rails server
```

Terminal 2 (React Frontend):
```bash
cd website_scanner_rails/client
npm run dev
```

### API Proxy Configuration

The React app is configured to proxy API requests to the Rails server via `vite.config.js`:
```javascript
server: {
  proxy: {
    '/api': {
      target: 'http://localhost:3000',
      changeOrigin: true,
    }
  }
}
```

## Comparison with Python Version

### Ruby/Rails Advantages
- **Rapid Development**: Rails conventions and generators speed up development
- **Developer Experience**: Built-in tools like scaffolding, migrations, and testing
- **Ecosystem**: Mature gem ecosystem for web development
- **Metaprogramming**: Powerful metaprogramming capabilities for elegant code

### Python/FastAPI Advantages
- **Performance**: Generally faster execution
- **Async Support**: Native async/await for concurrent operations
- **Simplicity**: Cleaner, more consistent syntax
- **AI/ML Integration**: Better if adding machine learning features

## Troubleshooting

### CORS Issues
If you encounter CORS errors, ensure `config/initializers/cors.rb` is properly configured to allow requests from your frontend origin.

### Port Conflicts
If port 3000 or 5173 are in use, you can specify different ports:
```bash
# Rails
rails server -p 4000

# React
npm run dev -- --port 5174
```

## License

This project is part of the Website Scanner project, originally built with Python/PyQt5 and now available in Ruby/Rails + React.
