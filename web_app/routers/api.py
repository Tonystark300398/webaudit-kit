from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel, HttpUrl
from typing import Optional, Dict, Any
import sys
import os

# Add project root to path
project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, project_root)

from src.core.basic_security_service import check_https, check_headers, check_directory_listing, check_server_version
from src.core.status_service import check_status

router = APIRouter()

router = APIRouter()

class ScanRequest(BaseModel):
    url: str

class ScanResponse(BaseModel):
    url: str
    online: bool
    http_code: int
    response_time: float
    https: bool
    headers: Dict[str, Optional[str]]
    directory_listing: list
    server: Optional[str]
    score: float
    total_points: int
    achieved_points: int
    security_checks: Dict[str, bool]
    recommendations: list
    warnings: list
    timestamp: str

def normalize_url(domain: str) -> Optional[str]:
    """Normalize URL - prioritize accessible URL"""
    import requests
    domain = domain.strip().lower()
    
    tests = []
    
    if domain.startswith(("http://", "https://")):
        tests.append(domain)
        if not domain.endswith("/"):
            tests.append(domain + "/")
    else:
        variations = [domain]
        if not domain.startswith("www."):
            variations.append("www." + domain)
        
        for var in variations:
            tests.append(f"http://{var}")
            tests.append(f"http://{var}/")
            tests.append(f"https://{var}")
            tests.append(f"https://{var}/")
    
    for test_url in tests:
        try:
            response = requests.get(
                test_url,
                timeout=8,
                allow_redirects=True,
                headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
            )
            return response.url
        except requests.exceptions.SSLError:
            if test_url.startswith("https://"):
                http_url = test_url.replace("https://", "http://", 1)
                try:
                    response = requests.get(http_url, timeout=8, allow_redirects=True)
                    return response.url
                except:
                    continue
        except (requests.RequestException, ConnectionError):
            continue
    
    return None

def calculate_security_score(https_check, headers, dirs, server):
    """Calculate security score 0-100%"""
    total_points = 0
    achieved_points = 0
    
    # HTTPS (30 points)
    total_points += 30
    if https_check:
        achieved_points += 30
    
    # Security Headers (40 points - 10 points/header)
    total_points += 40
    header_points = 0
    if headers:
        important_headers = ["Strict-Transport-Security", "X-Frame-Options", 
                           "X-Content-Type-Options", "Content-Security-Policy"]
        
        for header in important_headers:
            if headers.get(header):
                header_points += 10
    
    achieved_points += header_points
    
    # No Directory Listing (15 points)
    total_points += 15
    if not dirs:
        achieved_points += 15
    
    # Server Version Hidden (15 points)
    total_points += 15
    if not server or server == "" or server.lower() in ["none", "undefined", "unknown"]:
        achieved_points += 15
    else:
        if '/' in server:
            achieved_points += 5
        else:
            achieved_points += 10
    
    if total_points > 0:
        score_percent = round((achieved_points / total_points) * 100, 1)
    else:
        score_percent = 0
    
    return score_percent, total_points, achieved_points

def generate_recommendations(https_check, headers, dirs, server):
    """Generate improvement recommendations"""
    recommendations = []
    
    if not https_check:
        recommendations.append("- Set up HTTPS (SSL Certificate)")
    
    if headers:
        missing = [h for h, v in headers.items() if not v]
        for header in missing:
            if header == "Strict-Transport-Security":
                recommendations.append(f"- Add header: {header} (protect HTTPS redirect)")
            elif header == "Content-Security-Policy":
                recommendations.append(f"- Add header: {header} (prevent XSS)")
            else:
                recommendations.append(f"- Add header: {header}")
    
    if dirs:
        recommendations.append("- Disable Directory Listing in server config")
    
    if server and '/' in server:
        recommendations.append("- Hide server version in configuration")
    
    return recommendations

def generate_warnings(https_check, headers, dirs, server):
    """Generate security warnings"""
    warnings = []
    
    if not https_check:
        warnings.append("- Not using HTTPS — Data transmitted unencrypted.")
    
    if headers:
        for key, value in headers.items():
            if value is None:
                warnings.append(f"- Missing Security Header: {key}")
    
    if dirs:
        warnings.append("- Directory Listing enabled — Exposes directory structure and sensitive files.")
    
    if server:
        warnings.append(f"- Server version exposed ({server}) — Vulnerable to CVE targeting specific version.")
    
    if not warnings:
        warnings.append("- No serious risks detected.")
    
    return warnings

@router.post("/scan", response_model=ScanResponse)
async def perform_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Perform website security scan"""
    import time
    
    try:
        # Normalize URL
        normalized_url = normalize_url(request.url)
        if not normalized_url:
            raise HTTPException(status_code=400, detail="Cannot access website!")
        
        # Check Status
        status_result = check_status(normalized_url)
        
        # Check Security
        https_check = check_https(normalized_url)
        headers = check_headers(normalized_url)
        dirs = check_directory_listing(normalized_url)
        server = check_server_version(normalized_url)
        
        # Calculate Score
        score, total_points, achieved_points = calculate_security_score(
            https_check, headers, dirs, server
        )
        
        # Generate Recommendations
        recommendations = generate_recommendations(
            https_check, headers, dirs, server
        )
        
        # Generate Warnings
        warnings = generate_warnings(
            https_check, headers, dirs, server
        )
        
        # Security Checks
        security_checks = {
            'https': https_check,
            'hsts': bool(headers.get('Strict-Transport-Security') if headers else False),
            'xframe': bool(headers.get('X-Frame-Options') if headers else False),
            'xcontent': bool(headers.get('X-Content-Type-Options') if headers else False),
            'csp': bool(headers.get('Content-Security-Policy') if headers else False),
            'directory': not bool(dirs),
            'server': not bool(server)
        }
        
        return ScanResponse(
            url=normalized_url,
            online=status_result.get('online', False),
            http_code=status_result.get('http_code', 0),
            response_time=status_result.get('response_time_ms', 0),
            https=https_check,
            headers=headers or {},
            directory_listing=dirs or [],
            server=server,
            score=score,
            total_points=total_points,
            achieved_points=achieved_points,
            security_checks=security_checks,
            recommendations=recommendations,
            warnings=warnings,
            timestamp=time.strftime('%H:%M:%S %d/%m/%Y')
        )
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")
