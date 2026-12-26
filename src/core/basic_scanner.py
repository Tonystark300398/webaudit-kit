"""Basic security checks: HTTPS, security headers, directory listing, server banner."""
import requests
from urllib.parse import urljoin
from urllib.parse import urlparse

def check_https(url):
    """Kiểm tra website có thực sự dùng HTTPS không"""
    try:
        # Tách domain từ URL
        parsed = urlparse(url)
        domain = parsed.netloc
        
        # Thử kết nối HTTPS
        https_url = f"https://{domain}"
        response = requests.get(https_url, timeout=5, allow_redirects=True)
        
        # Kiểm tra URL cuối cùng có phải HTTPS không
        final_url = response.url
        return final_url.startswith("https://")
        
    except requests.exceptions.RequestException:
        return False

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
        return {}

def check_directory_listing(url, paths=None):
    """Kiểm tra directory listing - cải tiến chính xác hơn"""
    if paths is None:
        # LOẠI BỎ "/" - không kiểm tra trang chủ
        paths = ["/admin/", "/uploads/", "/backup/", "/images/", "/static/", 
                 "/assets/", "/data/", "/files/", "/tmp/", "/log/", "/config/"]
    
    exposed_dirs = []
    
    for path in paths:
        full_url = urljoin(url, path)
        try:
            r = requests.get(full_url, timeout=3, allow_redirects=False)
            
            # Chỉ kiểm tra nếu status 200 và không phải trang lỗi/redirect
            if r.status_code == 200:
                content = r.text.lower()
                
                # Các dấu hiệu CHÍNH XÁC của directory listing
                directory_indicators = [
                    '<title>index of',
                    '<title>directory listing for',
                    'parent directory',
                    'name</a>',
                    'last modified</a>',
                    'size</a>',
                    'description</a>',
                    '<a href="?',
                    'to parent directory',
                    '[to parent directory]',
                    'directory listing',
                    'indexes.htm'
                ]
                
                # Kiểm tra nội dung trả về giống directory listing
                is_directory_listing = any(indicator in content for indicator in directory_indicators)
                
                # Thêm điều kiện: không phải là trang HTML thông thường
                is_normal_page = '<html' in content and '<body' in content and len(content) > 1000
                
                if is_directory_listing and not is_normal_page:
                    exposed_dirs.append(full_url)
                    
        except requests.exceptions.RequestException:
            continue
    
    return exposed_dirs  # Trả về list rỗng nếu không tìm thấy

def check_server_version(url):
    """Kiểm tra version server từ header"""
    try:
        r = requests.get(url, timeout=5, allow_redirects=True)
        server = r.headers.get("Server", "Không xác định")
        return server
    except requests.exceptions.RequestException:
        return None
