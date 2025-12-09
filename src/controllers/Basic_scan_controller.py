import sys
import os
import requests
import time
from PyQt5.QtCore import pyqtSignal, QThread

# Tính đường dẫn tuyệt đối đến src/
current_file = os.path.abspath(__file__)  # controllers/Basic_scan_controller.py
controllers_dir = os.path.dirname(current_file)  # controllers/
src_dir = os.path.dirname(controllers_dir)      # src/

# Thêm src/ vào sys.path
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)

# Bây giờ import được
from core.basic_scanner_func2 import (
    check_https, check_headers, check_directory_listing, check_server_version
)
from core.status_checker_func1 import check_status
class Basic_scan_controller(QThread):
    """Thread để thực hiện quét website mà không block GUI"""
    scan_complete = pyqtSignal(dict)
    scan_error = pyqtSignal(str)
    
    def __init__(self, url):
        super().__init__()
        self.url = url
    
    def run(self):
        try:
            # ===== NORMALIZE URL =====
            normalized_url = self.normalize_url(self.url)
            if not normalized_url:
                self.scan_error.emit("Không thể truy cập website!")
                return
            
            # ===== CHECK STATUS =====
            status_result = check_status(normalized_url)
            
            # ===== CHECK SECURITY =====
            https_check = check_https(normalized_url)
            headers = check_headers(normalized_url)
            dirs = check_directory_listing(normalized_url)
            server = check_server_version(normalized_url)
            
            # ===== CALCULATE SCORE =====
            score, total_pts, achieved_pts = self.calculate_security_score(
                https_check, headers, dirs, server
            )
            
            # ===== GENERATE RECOMMENDATIONS =====
            recommendations = self.generate_recommendations(
                https_check, headers, dirs, server
            )
            
            # ===== GENERATE WARNINGS =====
            warnings = self.generate_warnings(
                https_check, headers, dirs, server
            )
            
            # ===== SECURITY CHECKS =====
            security_checks = {
                'https': https_check,
                'hsts': bool(headers.get('Strict-Transport-Security') if headers else False),
                'xframe': bool(headers.get('X-Frame-Options') if headers else False),
                'xcontent': bool(headers.get('X-Content-Type-Options') if headers else False),
                'csp': bool(headers.get('Content-Security-Policy') if headers else False),
                'directory': not bool(dirs),
                'server': not bool(server)
            }
            
            # ===== PREPARE RESULTS =====
            results = {
                'url': normalized_url,
                'online': status_result.get('online', False),
                'http_code': status_result.get('http_code', 0),
                'response_time': status_result.get('response_time_ms', 0),
                'https': https_check,
                'headers': headers or {},
                'directory_listing': dirs or [],
                'server': server,
                'score': score,
                'total_points': total_pts,
                'achieved_points': achieved_pts,
                'security_checks': security_checks,
                'recommendations': recommendations,
                'warnings': warnings,
                'timestamp': time.strftime('%H:%M:%S %d/%m/%Y')
            }
            
            self.scan_complete.emit(results)
            
        except Exception as e:
            self.scan_error.emit(f"Lỗi: {str(e)}")
    
    def normalize_url(self, domain):
        """Phiên bản đơn giản - ưu tiên URL có thể truy cập được"""
        domain = domain.strip().lower()
        
        # Xử lý các định dạng đầu vào
        tests = []
        
        if domain.startswith(("http://", "https://")):
            tests.append(domain)  # Giữ nguyên
            # Thêm / nếu cần
            if not domain.endswith("/"):
                tests.append(domain + "/")
        else:
            # Thử cả với và không có www
            variations = [domain]
            if not domain.startswith("www."):
                variations.append("www." + domain)
            
            for var in variations:
                tests.append(f"http://{var}")
                tests.append(f"http://{var}/")
                tests.append(f"https://{var}")
                tests.append(f"https://{var}/")
        
        # Thử từng URL
        for test_url in tests:
            try:
                response = requests.get(
                    test_url,
                    timeout=8,
                    allow_redirects=True,
                    headers={
                        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                    }
                )
                return response.url
            except requests.exceptions.SSLError:
                # SSL error -> thử chuyển sang HTTP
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
    
    def calculate_security_score(self, https_check, headers, dirs, server):
        """Tính điểm bảo mật từ 0-100%"""
        total_points = 0
        achieved_points = 0
        
        # 1. HTTPS (30 điểm)
        total_points += 30
        if https_check:
            achieved_points += 30
        
        # 2. Security Headers (40 điểm - 10 điểm/header)
        total_points += 40
        header_points = 0
        if headers:
            important_headers = ["Strict-Transport-Security", "X-Frame-Options", 
                               "X-Content-Type-Options", "Content-Security-Policy"]
            
            for header in important_headers:
                if headers.get(header):
                    header_points += 10
        
        achieved_points += header_points
        
        # 3. No Directory Listing (15 điểm)
        total_points += 15
        if not dirs:
            achieved_points += 15
        
        # 4. Server Version Hidden (15 điểm)
        total_points += 15
        if not server or server == "" or server.lower() in ["none", "undefined", "unknown"]:
            achieved_points += 15
        else:
            if '/' in server:
                achieved_points += 5
            else:
                achieved_points += 10
        
        # Tính tỉ lệ %
        if total_points > 0:
            score_percent = round((achieved_points / total_points) * 100, 1)
        else:
            score_percent = 0
        
        return score_percent, total_points, achieved_points
    
    def generate_recommendations(self, https_check, headers, dirs, server):
        """Tạo danh sách đề xuất cải thiện"""
        recommendations = []
        
        if not https_check:
            recommendations.append("🔸 Thiết lập HTTPS (SSL Certificate)")
        
        if headers:
            missing = [h for h, v in headers.items() if not v]
            for header in missing:
                if header == "Strict-Transport-Security":
                    recommendations.append(f"🔸 Thêm header: {header} (bảo vệ chuyển hướng HTTPS)")
                elif header == "Content-Security-Policy":
                    recommendations.append(f"🔸 Thêm header: {header} (chống XSS)")
                else:
                    recommendations.append(f"🔸 Thêm header: {header}")
        
        if dirs:
            recommendations.append("🔸 Tắt Directory Listing trong server config")
        
        if server and '/' in server:
            recommendations.append("🔸 Ẩn server version trong cấu hình")
        
        return recommendations
    
    def generate_warnings(self, https_check, headers, dirs, server):
        """Tạo cảnh báo bảo mật"""
        warnings = []
        
        if not https_check:
            warnings.append("❌ Không dùng HTTPS — Dữ liệu truyền đi không được mã hóa.")
        
        if headers:
            for key, value in headers.items():
                if value is None:
                    warnings.append(f"❌ Thiếu Header bảo mật: {key}")
        
        if dirs:
            warnings.append("⚠️ Directory Listing đang bật — Lộ cấu trúc thư mục và file nhạy cảm.")
        
        if server:
            warnings.append(f"⚠️ Lộ phiên bản máy chủ ({server}) — Dễ bị dò CVE đúng phiên bản.")
        
        if not warnings:
            return ["🔐 Không phát hiện rủi ro nghiêm trọng."]
        
        return warnings
