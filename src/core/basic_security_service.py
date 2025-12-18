# Security_checker/security.py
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

# def check_headers(url):
#     """Kiểm tra các header cơ bản của website"""
#     try:
#         r = requests.get(url, timeout=5)
#         headers = r.headers
#         # Ví dụ kiểm tra một số header bảo mật cơ bản
#         security_headers = {
#             "Strict-Transport-Security": headers.get("Strict-Transport-Security"),
#             "X-Frame-Options": headers.get("X-Frame-Options"),
#             "X-Content-Type-Options": headers.get("X-Content-Type-Options"),
#             "Content-Security-Policy": headers.get("Content-Security-Policy"),
#         }
#         return security_headers
#     except requests.exceptions.RequestException:
#         return {}
def check_headers(url):
    """Kiểm tra các header cơ bản của website - Phiên bản mở rộng security headers"""
    try:
        r = requests.get(url, timeout=5)
        headers = r.headers
        
        # ========== DANH SÁCH ĐẦY ĐỦ SECURITY HEADERS ==========
        security_headers = {
            # 🚨 NHÓM QUAN TRỌNG NHẤT (Critical)
            "Strict-Transport-Security": headers.get("Strict-Transport-Security"),
            "Content-Security-Policy": headers.get("Content-Security-Policy"),
            "X-Frame-Options": headers.get("X-Frame-Options"),
            "X-Content-Type-Options": headers.get("X-Content-Type-Options"),
            
            # 🔒 NHÓM QUAN TRỌNG (Important)
            "Referrer-Policy": headers.get("Referrer-Policy"),
            "Permissions-Policy": headers.get("Permissions-Policy"),
            
            # ⚠️ NHÓM PHÒNG THỦ (Defensive)
            "X-XSS-Protection": headers.get("X-XSS-Protection"),
            "Cross-Origin-Opener-Policy": headers.get("Cross-Origin-Opener-Policy"),
            "Cross-Origin-Embedder-Policy": headers.get("Cross-Origin-Embedder-Policy"),
            "Cross-Origin-Resource-Policy": headers.get("Cross-Origin-Resource-Policy"),
            
            # 🛡️ NHÓM CŨ NHƯNG VẪN GẶP (Legacy)
            "Expect-CT": headers.get("Expect-CT"),
            "Public-Key-Pins": headers.get("Public-Key-Pins"),
            "Feature-Policy": headers.get("Feature-Policy"),
            
            # 🔍 NHÓM KIỂM SOÁT TRUY CẬP (Access Control)
            "Access-Control-Allow-Origin": headers.get("Access-Control-Allow-Origin"),
            
            # 📝 NHÓM BỔ SUNG (Additional)
            "X-Permitted-Cross-Domain-Policies": headers.get("X-Permitted-Cross-Domain-Policies"),
            "Clear-Site-Data": headers.get("Clear-Site-Data"),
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
