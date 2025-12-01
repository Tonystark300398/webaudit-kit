# Security_checker/security.py
import requests
from urllib.parse import urljoin

def check_https(url):
    """Kiểm tra website có dùng HTTPS không"""
    return url.startswith("https://")

def check_headers(url):
    """Kiểm tra các header cơ bản của website"""
    try:
        r = requests.get(url, timeout=5)
        headers = r.headers
        # Ví dụ kiểm tra một số header bảo mật cơ bản
        security_headers = {
            "Strict-Transport-Security": headers.get("Strict-Transport-Security"),
            "X-Frame-Options": headers.get("X-Frame-Options"),
            "X-Content-Type-Options": headers.get("X-Content-Type-Options"),
            "Content-Security-Policy": headers.get("Content-Security-Policy"),
        }
        return security_headers
    except requests.exceptions.RequestException:
        return None

def check_directory_listing(url, paths=None):
    """Kiểm tra lộ directory cơ bản"""
    if paths is None:
        paths = ["/", "/admin/", "/uploads/", "/backup/"]
    
    exposed_dirs = []
    for path in paths:
        full_url = urljoin(url, path)
        try:
            r = requests.get(full_url, timeout=5)
            if "Index of" in r.text or r.status_code == 200:
                exposed_dirs.append(full_url)
        except requests.exceptions.RequestException:
            pass
    return exposed_dirs

def check_server_version(url):
    """Kiểm tra version server từ header"""
    try:
        r = requests.get(url, timeout=5)
        server = r.headers.get("Server", "Không xác định")
        return server
    except requests.exceptions.RequestException:
        return "Không xác định"
