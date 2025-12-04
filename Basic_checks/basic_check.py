# basic_check.py
"""
Module thực hiện các kiểm tra bảo mật cơ bản cho website
Dựa trên biểu đồ use case: Admin và User với các chức năng quét lỗi
"""

import requests
import urllib.parse
from bs4 import BeautifulSoup
import re
import time
from typing import Dict, List, Tuple, Optional, Any


class BasicSecurityScanner:
    """Lớp thực hiện các kiểm tra bảo mật cơ bản"""
    
    def __init__(self, target_url: str, timeout: int = 10):
        """
        Khởi tạo scanner
        
        Args:
            target_url: URL mục tiêu cần kiểm tra
            timeout: Thời gian timeout cho request (giây)
        """
        self.target_url = target_url.rstrip('/')
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
        })
        self.results = {
            'url': target_url,
            'scan_time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'basic_checks': {},
            'xss_vulnerabilities': [],
            'open_redirects': [],
            'directory_listing': [],
            'common_vulns': [],
            'warnings': [],
            'recommendations': []
        }
    
    def scan_all(self) -> Dict:
        """
        Thực hiện tất cả các kiểm tra
        
        Returns:
            Dict: Kết quả tất cả các kiểm tra
        """
        print(f"[*] Bắt đầu quét: {self.target_url}")
        print("-" * 60)
        
        # 1. Quét lỗi phổ biến (Dành cho Admin)
        print("\n[1/5] 🔍 QUÉT LỖI PHỔ BIẾN")
        self.common_vulnerabilities_scan()
        
        # 2. Kiểm tra XSS cơ bản (Dành cho Admin)
        print("\n[2/5] 🎯 KIỂM TRA LỖI XSS CƠ BẢN")
        self.basic_xss_scan()
        
        # 3. Kiểm tra Open Redirect (Dành cho Admin)
        print("\n[3/5] 🔄 KIỂM TRA LỖI OPEN REDIRECT")
        self.open_redirect_scan()
        
        # 4. Kiểm tra Directory Listing (Dành cho User)
        print("\n[4/5] 📁 KIỂM TRA LỖI LIỆT KÊ THƯ MỤC")
        self.directory_listing_scan()
        
        # 5. Kiểm tra cơ bản
        print("\n[5/5] ⚙️ KIỂM TRA CẤU HÌNH CƠ BẢN")
        self.basic_configuration_checks()
        
        print(f"\n{'='*60}")
        print(f"[✓] HOÀN THÀNH QUÉT: {self.target_url}")
        print('='*60)
        
        # In báo cáo chi tiết
        self.print_detailed_report()
        
        return self.results
    
    def common_vulnerabilities_scan(self):
        """Quét các lỗ hổng phổ biến"""
        print("  └─ Đang kiểm tra các lỗ hổng phổ biến...")
        
        try:
            # 1. Kiểm tra HTTP Methods nguy hiểm
            print("    ├─ Kiểm tra HTTP Methods nguy hiểm...")
            self.check_dangerous_methods()
            
            # 2. Kiểm tra file nhạy cảm
            print("    ├─ Kiểm tra file nhạy cảm...")
            self.check_sensitive_files()
            
            # 3. Kiểm tra information leakage
            print("    ├─ Kiểm tra rò rỉ thông tin...")
            self.check_information_leakage()
            
            # 4. Kiểm tra SQL Injection cơ bản
            print("    ├─ Kiểm tra SQL Injection cơ bản...")
            self.basic_sql_injection_check()
            
            # 5. Kiểm tra CORS misconfiguration
            print("    └─ Kiểm tra cấu hình CORS...")
            self.check_cors_configuration()
            
        except Exception as e:
            self.results['warnings'].append(f"Lỗi khi quét vulnerabilities: {str(e)}")
    
    def check_dangerous_methods(self):
        """Kiểm tra các HTTP Methods nguy hiểm"""
        dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'OPTIONS', 'PATCH']
        enabled_methods = []
        
        try:
            response = self.session.options(self.target_url, timeout=self.timeout)
            if 'Allow' in response.headers:
                allowed_methods = response.headers['Allow'].split(', ')
                for method in dangerous_methods:
                    if method in allowed_methods:
                        enabled_methods.append(method)
            
            if enabled_methods:
                self.results['common_vulns'].append({
                    'type': 'DANGEROUS_HTTP_METHODS',
                    'severity': 'MEDIUM',
                    'description': f'Phát hiện methods nguy hiểm được enabled: {", ".join(enabled_methods)}',
                    'details': {
                        'methods_found': enabled_methods,
                        'full_allowed_methods': allowed_methods
                    },
                    'risk': 'Kẻ tấn công có thể sử dụng các methods này để thay đổi hoặc xóa dữ liệu',
                    'recommendation': 'Vô hiệu hóa các methods không cần thiết trên server configuration'
                })
                print(f"      ⚠️ Phát hiện: Methods nguy hiểm: {', '.join(enabled_methods)}")
            else:
                print(f"      ✓ Không phát hiện methods nguy hiểm")
                
        except Exception as e:
            print(f"      ✗ Không thể kiểm tra HTTP methods: {str(e)}")
    
    def check_sensitive_files(self):
        """Kiểm tra các file cấu hình nhạy cảm"""
        sensitive_files = [
            '.env', '.git/config', '.htaccess', 'web.config',
            'phpinfo.php', 'test.php', 'info.php',
            'robots.txt', 'sitemap.xml', 'crossdomain.xml',
            'clientaccesspolicy.xml', '.DS_Store',
            'backup.zip', 'database.sql', 'dump.sql',
            'config.php', 'settings.php', 'wp-config.php'
        ]
        
        found_files = []
        print(f"      ├─ Quét {len(sensitive_files)} file nhạy cảm...")
        
        for file in sensitive_files:
            test_url = f"{self.target_url}/{file}"
            try:
                response = self.session.get(test_url, timeout=self.timeout, allow_redirects=False)
                if response.status_code == 200:
                    # Kiểm tra content không phải là 404 page
                    if not self.is_error_page(response.text):
                        found_files.append(file)
                        print(f"      │  ⚠️ Tìm thấy: {file}")
            except:
                continue
        
        if found_files:
            self.results['common_vulns'].append({
                'type': 'SENSITIVE_FILES_EXPOSED',
                'severity': 'HIGH',
                'description': f'Phát hiện {len(found_files)} file nhạy cảm có thể truy cập công khai',
                'details': {
                    'files_found': found_files,
                    'total_scanned': len(sensitive_files)
                },
                'risk': 'Kẻ tấn công có thể truy cập thông tin cấu hình, mã nguồn, hoặc backup database',
                'recommendation': 'Chặn truy cập đến các file cấu hình và backup trong web server configuration'
            })
            print(f"      └─ ⚠️ PHÁT HIỆN NGUY HIỂM: {len(found_files)} file nhạy cảm!")
        else:
            print(f"      └─ ✓ Không tìm thấy file nhạy cảm")
    
    def check_information_leakage(self):
        """Kiểm tra rò rỉ thông tin"""
        print(f"      ├─ Kiểm tra rò rỉ thông tin...")
        
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            
            # Kiểm tra headers
            headers = response.headers
            info_leaks = []
            
            # 1. Server header với version
            if 'Server' in headers:
                server_info = headers['Server']
                self.results['basic_checks']['server_info'] = server_info
                
                # Cảnh báo nếu hiển thị phiên bản chi tiết
                version_match = re.search(r'(\d+\.\d+(\.\d+)?)', server_info)
                if version_match:
                    info_leaks.append(f"Server version: {server_info}")
                    print(f"      │  ⚠️ Tiết lộ server version: {server_info}")
            
            # 2. X-Powered-By header
            if 'X-Powered-By' in headers:
                info_leaks.append(f"X-Powered-By: {headers['X-Powered-By']}")
                print(f"      │  ⚠️ Tiết lộ công nghệ: {headers['X-Powered-By']}")
            
            # 3. Kiểm tra trong HTML
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Tìm comment chứa thông tin nhạy cảm
            comments = soup.find_all(string=lambda text: isinstance(text, str) and '<!--' in text)
            sensitive_patterns = [
                r'database', r'password', r'secret', r'key',
                r'localhost', r'127\.0\.0\.1', r'debug',
                r'version', r'admin', r'backup'
            ]
            
            sensitive_comments = []
            for comment in comments:
                for pattern in sensitive_patterns:
                    if re.search(pattern, comment, re.IGNORECASE):
                        sensitive_comments.append(comment[:100] + "...")
                        break
            
            if sensitive_comments:
                info_leaks.append(f"Sensitive comments found: {len(sensitive_comments)}")
                print(f"      │  ⚠️ Phát hiện comment nhạy cảm trong HTML")
            
            # 4. Kiểm tra error messages
            error_patterns = [
                r'error', r'warning', r'notice', r'stack trace',
                r'mysql', r'sql', r'odbc', r'database',
                r'syntax error', r'undefined'
            ]
            
            error_messages = []
            for pattern in error_patterns:
                if re.search(pattern, response.text, re.IGNORECASE):
                    error_messages.append(pattern)
            
            if error_messages:
                info_leaks.append(f"Error messages: {', '.join(error_messages[:3])}")
                print(f"      │  ⚠️ Phát hiện thông báo lỗi: {', '.join(error_messages[:3])}")
            
            if info_leaks:
                self.results['common_vulns'].append({
                    'type': 'INFORMATION_LEAKAGE',
                    'severity': 'LOW',
                    'description': f'Phát hiện {len(info_leaks)} điểm rò rỉ thông tin',
                    'details': {
                        'leaks_found': info_leaks,
                        'sensitive_comments': sensitive_comments[:3] if sensitive_comments else [],
                        'error_messages': error_messages
                    },
                    'risk': 'Thông tin tiết lộ có thể giúp kẻ tấn công hiểu rõ hệ thống và tìm điểm yếu',
                    'recommendation': 'Ẩn server headers, remove debug comments, và cấu hình error pages'
                })
            else:
                print(f"      └─ ✓ Không phát hiện rò rỉ thông tin nghiêm trọng")
                    
        except Exception as e:
            print(f"      └─ ✗ Lỗi kiểm tra information leakage: {str(e)}")
    
    def basic_sql_injection_check(self):
        """Kiểm tra SQL Injection cơ bản"""
        test_payloads = [
            "'", "''", "' OR '1'='1", "' OR '1'='1' --",
            '" OR "1"="1', "' UNION SELECT NULL--",
            "1 AND 1=1", "1 AND 1=2"
        ]
        
        print(f"      ├─ Kiểm tra SQL Injection...")
        
        # Tìm forms trong trang
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            vulnerable_forms = []
            
            for form in forms:
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                
                # Lấy tất cả input fields
                inputs = form.find_all('input')
                params = {}
                
                for inp in inputs:
                    name = inp.get('name')
                    if name and inp.get('type') not in ['submit', 'button']:
                        params[name] = "test"
                
                if not params:
                    continue
                
                # Test với từng payload
                for payload in test_payloads:
                    test_params = params.copy()
                    for key in test_params:
                        test_params[key] = payload
                    
                    try:
                        if method == 'post':
                            test_response = self.session.post(
                                self._make_absolute_url(action),
                                data=test_params,
                                timeout=self.timeout
                            )
                        else:
                            test_response = self.session.get(
                                self._make_absolute_url(action),
                                params=test_params,
                                timeout=self.timeout
                            )
                        
                        # Phân tích response cho SQL errors
                        sql_errors = [
                            r"sql", r"mysql", r"database", r"syntax",
                            r"you have an error", r"unclosed quotation",
                            r"odbc", r"ora-", r"postgresql"
                        ]
                        
                        response_text = test_response.text.lower()
                        for error in sql_errors:
                            if re.search(error, response_text, re.IGNORECASE):
                                vulnerable_forms.append({
                                    'form_action': action,
                                    'method': method,
                                    'payload': payload,
                                    'parameters': list(params.keys())
                                })
                                print(f"      │  ⚠️ Phát hiện SQLi: form {action} với payload '{payload[:20]}...'")
                                break
                                
                    except Exception as e:
                        continue
            
            if vulnerable_forms:
                self.results['common_vulns'].append({
                    'type': 'POTENTIAL_SQL_INJECTION',
                    'severity': 'HIGH',
                    'description': f'Phát hiện {len(vulnerable_forms)} form có dấu hiệu SQL Injection',
                    'details': {
                        'vulnerable_forms': vulnerable_forms,
                        'payloads_used': test_payloads
                    },
                    'risk': 'Kẻ tấn công có thể truy cập, sửa đổi, hoặc xóa dữ liệu trong database',
                    'recommendation': 'Sử dụng parameterized queries, input validation, và prepared statements'
                })
                print(f"      └─ ⚠️ PHÁT HIỆN NGUY HIỂM: {len(vulnerable_forms)} form có SQLi!")
            else:
                print(f"      └─ ✓ Không phát hiện SQL Injection")
                        
        except Exception as e:
            print(f"      └─ ✗ Lỗi kiểm tra SQL Injection: {str(e)}")
    
    def check_cors_configuration(self):
        """Kiểm tra cấu hình CORS"""
        print(f"      ├─ Kiểm tra cấu hình CORS...")
        
        try:
            # Gửi request với Origin header
            headers = {'Origin': 'https://evil.com'}
            response = self.session.get(self.target_url, headers=headers, timeout=self.timeout)
            
            # Kiểm tra CORS headers
            if 'Access-Control-Allow-Origin' in response.headers:
                acao = response.headers['Access-Control-Allow-Origin']
                
                if acao == '*':
                    self.results['common_vulns'].append({
                        'type': 'CORS_MISCONFIGURATION',
                        'severity': 'MEDIUM',
                        'description': 'CORS được cấu hình cho phép tất cả origins (*)',
                        'details': {
                            'header_value': acao,
                            'test_origin': 'https://evil.com'
                        },
                        'risk': 'Kẻ tấn công có thể thực hiện cross-origin requests từ bất kỳ domain nào',
                        'recommendation': 'Giới hạn Access-Control-Allow-Origin đến domains cụ thể, chỉ các domain tin cậy'
                    })
                    print(f"      │  ⚠️ CORS cho phép tất cả origins (*)")
                elif 'evil.com' in acao or acao == 'https://evil.com':
                    self.results['common_vulns'].append({
                        'type': 'CORS_MISCONFIGURATION',
                        'severity': 'HIGH',
                        'description': 'CORS reflect origin từ request (Reflected Origin)',
                        'details': {
                            'header_value': acao,
                            'test_origin': 'https://evil.com'
                        },
                        'risk': 'Kẻ tấn công có thể lừa người dùng truy cập domain độc hại để thực hiện request',
                        'recommendation': 'Không reflect origin từ request, sử dụng whitelist domains cụ thể'
                    })
                    print(f"      │  ⚠️ CORS reflect origin: {acao}")
                else:
                    print(f"      │  ✓ CORS được cấu hình đúng")
            else:
                print(f"      └─ ✓ Không có CORS header (an toàn)")
                    
        except Exception as e:
            print(f"      └─ ✗ Lỗi kiểm tra CORS: {str(e)}")
    
    def basic_xss_scan(self):
        """Kiểm tra lỗi XSS cơ bản"""
        xss_payloads = [
            '<script>alert("XSS")</script>',
            '<img src=x onerror=alert("XSS")>',
            '<svg onload=alert("XSS")>',
            '" onmouseover="alert(\'XSS\')',
            "' onfocus='alert(\"XSS\")",
            'javascript:alert("XSS")',
            '<body onload=alert("XSS")>',
            '<iframe src="javascript:alert(`XSS`)">'
        ]
        
        print("  └─ Đang kiểm tra XSS cơ bản...")
        
        # Thu thập các điểm có thể inject
        injection_points = self._collect_injection_points()
        
        print(f"    ├─ Tìm thấy {len(injection_points)} điểm có thể inject")
        
        found_xss = []
        
        for i, point in enumerate(injection_points[:15]):  # Giới hạn số điểm test
            point_type, url, param_name, param_value = point
            
            if i % 5 == 0:
                print(f"    │  Đang test điểm {i+1}/{min(15, len(injection_points))}...")
            
            for payload in xss_payloads[:3]:  # Test với 3 payload đầu
                try:
                    if point_type == 'GET':
                        params = {param_name: payload}
                        response = self.session.get(url, params=params, timeout=self.timeout)
                    elif point_type == 'POST':
                        data = {param_name: payload}
                        response = self.session.post(url, data=data, timeout=self.timeout)
                    else:
                        continue
                    
                    # Kiểm tra payload có được reflect không
                    if payload in response.text:
                        found_xss.append({
                            'type': point_type,
                            'url': url,
                            'parameter': param_name,
                            'payload': payload,
                            'response_preview': response.text[:100]
                        })
                        print(f"    │  ⚠️ Phát hiện XSS: {param_name} trên {url}")
                        break  # Chỉ cần 1 payload thành công cho mỗi điểm
                        
                except Exception as e:
                    continue
        
        if found_xss:
            self.results['xss_vulnerabilities'] = found_xss
            print(f"    └─ ⚠️ PHÁT HIỆN: {len(found_xss)} điểm XSS!")
        else:
            print(f"    └─ ✓ Không phát hiện XSS reflected")
    
    def _collect_injection_points(self) -> List[Tuple]:
        """Thu thập các điểm có thể inject (parameters)"""
        injection_points = []
        
        try:
            # 1. GET parameters từ URL
            parsed_url = urllib.parse.urlparse(self.target_url)
            query_params = urllib.parse.parse_qs(parsed_url.query)
            
            for param in query_params:
                injection_points.append(('GET', self.target_url, param, query_params[param][0]))
            
            # 2. Thu thập từ forms
            response = self.session.get(self.target_url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Forms
            forms = soup.find_all('form')
            for form in forms:
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                form_url = self._make_absolute_url(action)
                
                inputs = form.find_all('input')
                for inp in inputs:
                    name = inp.get('name')
                    if name and inp.get('type') not in ['submit', 'button', 'hidden']:
                        value = inp.get('value', '')
                        injection_points.append((method.upper(), form_url, name, value))
            
            # 3. Tìm các link có parameters
            links = soup.find_all('a', href=True)
            for link in links:
                href = link['href']
                if '?' in href:
                    full_url = self._make_absolute_url(href)
                    parsed = urllib.parse.urlparse(full_url)
                    params = urllib.parse.parse_qs(parsed.query)
                    
                    for param in params:
                        injection_points.append(('GET', full_url, param, params[param][0]))
            
        except Exception as e:
            pass
        
        return injection_points
    
    def open_redirect_scan(self):
        """Kiểm tra lỗi Open Redirect"""
        redirect_params = ['url', 'redirect', 'next', 'return', 'returnTo',
                          'redirect_url', 'redirect_to', 'goto', 'target']
        
        test_urls = [
            'https://evil.com',
            'http://evil.com',
            '//evil.com',
            '/\\evil.com',
            'javascript:alert(1)'
        ]
        
        print("  └─ Đang kiểm tra Open Redirect...")
        
        # Thu thập các parameter có thể redirect
        redirect_points = self._collect_redirect_points()
        
        print(f"    ├─ Tìm thấy {len(redirect_points)} điểm redirect")
        
        found_redirects = []
        
        for point in redirect_points[:10]:  # Giới hạn test
            param_type, url, param_name, original_value = point
            
            for test_url in test_urls[:2]:  # Test với 2 URL đầu
                try:
                    if param_type == 'GET':
                        params = {param_name: test_url}
                        response = self.session.get(url, params=params, timeout=self.timeout,
                                                   allow_redirects=False)
                    elif param_type == 'POST':
                        data = {param_name: test_url}
                        response = self.session.post(url, data=data, timeout=self.timeout,
                                                    allow_redirects=False)
                    else:
                        continue
                    
                    # Kiểm tra redirect
                    if response.status_code in [301, 302, 303, 307, 308]:
                        location = response.headers.get('Location', '')
                        
                        # Kiểm tra xem redirect đến external domain
                        if test_url in location or 'evil.com' in location:
                            found_redirects.append({
                                'url': url,
                                'parameter': param_name,
                                'payload': test_url,
                                'redirect_location': location,
                                'status_code': response.status_code
                            })
                            print(f"    │  ⚠️ Phát hiện Open Redirect: {param_name} -> {location[:50]}")
                            break
                            
                except Exception as e:
                    continue
        
        if found_redirects:
            self.results['open_redirects'] = found_redirects
            print(f"    └─ ⚠️ PHÁT HIỆN: {len(found_redirects)} điểm Open Redirect!")
        else:
            print(f"    └─ ✓ Không phát hiện Open Redirect")
    
    def _collect_redirect_points(self) -> List[Tuple]:
        """Thu thập các parameter có thể dùng để redirect"""
        redirect_points = []
        
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # 1. Tìm trong URL hiện tại
            parsed_url = urllib.parse.urlparse(self.target_url)
            query_params = urllib.parse.parse_qs(parsed_url.query)
            
            redirect_keywords = ['url', 'redirect', 'next', 'return', 'goto', 'target']
            for param in query_params:
                if any(keyword in param.lower() for keyword in redirect_keywords):
                    redirect_points.append(('GET', self.target_url, param, query_params[param][0]))
            
            # 2. Tìm trong forms
            forms = soup.find_all('form')
            for form in forms:
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                form_url = self._make_absolute_url(action)
                
                inputs = form.find_all('input')
                for inp in inputs:
                    name = inp.get('name')
                    if name:
                        name_lower = name.lower()
                        if any(keyword in name_lower for keyword in redirect_keywords):
                            value = inp.get('value', '')
                            redirect_points.append((method.upper(), form_url, name, value))
            
            # 3. Tìm trong links
            links = soup.find_all('a', href=True)
            for link in links:
                href = link['href']
                if '?' in href:
                    full_url = self._make_absolute_url(href)
                    parsed = urllib.parse.urlparse(full_url)
                    params = urllib.parse.parse_qs(parsed.query)
                    
                    for param in params:
                        if any(keyword in param.lower() for keyword in redirect_keywords):
                            redirect_points.append(('GET', full_url, param, params[param][0]))
            
        except Exception as e:
            pass
        
        return redirect_points
    
    def directory_listing_scan(self):
        """Kiểm tra lỗi liệt kê thư mục"""
        common_directories = [
            '', 'admin', 'administrator', 'backup', 'backups',
            'data', 'database', 'db', 'docs', 'documents',
            'files', 'images', 'img', 'js', 'css',
            'uploads', 'downloads', 'temp', 'tmp',
            'logs', 'config', 'configuration',
            'wp-admin', 'wp-content', 'wp-includes',
            'phpmyadmin', 'mysql', 'sql', 'cgi-bin'
        ]
        
        print("  └─ Đang kiểm tra Directory Listing...")
        
        found_listings = []
        
        for i, directory in enumerate(common_directories):
            test_url = f"{self.target_url}/{directory}" if directory else self.target_url
            
            if i % 10 == 0:
                print(f"    ├─ Đang test thư mục {i+1}/{len(common_directories)}...")
            
            try:
                response = self.session.get(test_url, timeout=self.timeout)
                
                # Các dấu hiệu của directory listing
                indicators = [
                    '<title>Index of /',
                    '<h1>Index of /',
                    'Directory listing for /',
                    '[To Parent Directory]',
                    'Parent Directory</a>',
                    '<img src="/icons/folder.gif"',
                    'Last modified</th>',
                    'Size</th>'
                ]
                
                for indicator in indicators:
                    if indicator in response.text:
                        found_listings.append({
                            'directory': directory if directory else '/',
                            'url': test_url,
                            'evidence': indicator,
                            'response_code': response.status_code
                        })
                        print(f"    │  ⚠️ Phát hiện Directory Listing: {test_url}")
                        break
                        
            except Exception as e:
                continue
        
        if found_listings:
            self.results['directory_listing'] = found_listings
            print(f"    └─ ⚠️ PHÁT HIỆN: {len(found_listings)} thư mục có listing!")
        else:
            print(f"    └─ ✓ Không phát hiện Directory Listing")
    
    def basic_configuration_checks(self):
        """Kiểm tra cấu hình cơ bản"""
        print("  └─ Đang kiểm tra cấu hình cơ bản...")
        
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            
            print(f"    ├─ Response time: {response.elapsed.total_seconds():.2f}s")
            print(f"    ├─ HTTP Status: {response.status_code}")
            
            # 1. HTTPS
            is_https = self.target_url.startswith('https://')
            self.results['basic_checks']['https'] = is_https
            
            if not is_https:
                self.results['recommendations'].append(
                    "Sử dụng HTTPS để bảo vệ dữ liệu truyền tải"
                )
                print(f"    ├─ ⚠️ WARNING: Sử dụng HTTP thay vì HTTPS")
            else:
                print(f"    ├─ ✓ Đang sử dụng HTTPS")
            
            # 2. HTTP Headers bảo mật
            headers = response.headers
            
            security_headers = {
                'Strict-Transport-Security': {'present': False, 'value': ''},
                'X-Frame-Options': {'present': False, 'value': ''},
                'X-Content-Type-Options': {'present': False, 'value': ''},
                'Content-Security-Policy': {'present': False, 'value': ''},
                'X-XSS-Protection': {'present': False, 'value': ''},
                'Referrer-Policy': {'present': False, 'value': ''}
            }
            
            missing_headers = []
            for header in security_headers.keys():
                if header in headers:
                    security_headers[header]['present'] = True
                    security_headers[header]['value'] = headers[header]
                else:
                    missing_headers.append(header)
            
            self.results['basic_checks']['security_headers'] = security_headers
            
            if missing_headers:
                print(f"    ├─ ⚠️ Thiếu security headers: {', '.join(missing_headers[:3])}")
                self.results['recommendations'].append(
                    f"Thêm các security headers: {', '.join(missing_headers[:3])}"
                )
            else:
                print(f"    ├─ ✓ Tất cả security headers đã được cấu hình")
            
            # 3. Server software
            if 'Server' in headers:
                self.results['basic_checks']['server'] = headers['Server']
                print(f"    ├─ Server: {headers['Server']}")
            
            # 4. Response code
            self.results['basic_checks']['http_status'] = response.status_code
            
            # 5. Response time
            self.results['basic_checks']['response_time'] = response.elapsed.total_seconds()
            
            print(f"    └─ ✓ Kiểm tra cấu hình hoàn thành")
            
        except Exception as e:
            print(f"    └─ ✗ Lỗi kiểm tra cấu hình: {str(e)}")
            self.results['warnings'].append(f"Lỗi kiểm tra cấu hình: {str(e)}")
    
    def _make_absolute_url(self, url: str) -> str:
        """Chuyển relative URL thành absolute URL"""
        if not url:
            return self.target_url
        
        if url.startswith('http://') or url.startswith('https://'):
            return url
        elif url.startswith('/'):
            # Lấy base URL
            parsed = urllib.parse.urlparse(self.target_url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            return base_url + url
        else:
            return f"{self.target_url}/{url}"
    
    def is_error_page(self, content: str) -> bool:
        """Kiểm tra có phải là error page không"""
        error_indicators = [
            '404', 'not found', 'page not found',
            'error', 'sorry', 'oops',
            'the page cannot be found',
            'the requested url was not found'
        ]
        
        content_lower = content.lower()
        for indicator in error_indicators:
            if indicator in content_lower:
                return True
        return False
    
    def print_detailed_report(self):
        """In báo cáo chi tiết về các lỗi phát hiện được"""
        print("\n" + "="*80)
        print("📊 BÁO CÁO CHI TIẾT CÁC LỖI BẢO MẬT")
        print("="*80)
        
        total_vulns = (len(self.results['common_vulns']) + 
                      len(self.results['xss_vulnerabilities']) + 
                      len(self.results['open_redirects']))
        
        # Phân loại mức độ nghiêm trọng
        severity_counts = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        
        for vuln in self.results['common_vulns']:
            severity_counts[vuln['severity']] += 1
        
        print(f"\n📈 TỔNG QUAN:")
        print(f"   • URL: {self.results['url']}")
        print(f"   • Thời gian scan: {self.results['scan_time']}")
        print(f"   • Tổng lỗi: {total_vulns} (HIGH: {severity_counts['HIGH']}, MEDIUM: {severity_counts['MEDIUM']}, LOW: {severity_counts['LOW']})")
        print(f"   • XSS: {len(self.results['xss_vulnerabilities'])}")
        print(f"   • Open Redirect: {len(self.results['open_redirects'])}")
        print(f"   • Directory Listing: {len(self.results['directory_listing'])}")
        
        # In chi tiết các lỗi phổ biến
        if self.results['common_vulns']:
            print("\n" + "🔴 LỖI PHỔ BIẾN PHÁT HIỆN:")
            print("-"*80)
            
            for i, vuln in enumerate(self.results['common_vulns'], 1):
                print(f"\n{i}. [{vuln['severity']}] {vuln['type']}")
                print(f"   📝 {vuln['description']}")
                print(f"   ⚠️  RỦI RO: {vuln.get('risk', 'Không xác định')}")
                print(f"   💡 ĐỀ XUẤT: {vuln['recommendation']}")
                
                # In chi tiết thêm nếu có
                if 'details' in vuln:
                    details = vuln['details']
                    if isinstance(details, dict):
                        for key, value in details.items():
                            if isinstance(value, list):
                                if value:
                                    print(f"   📋 {key}: {', '.join(map(str, value[:3]))}")
                                    if len(value) > 3:
                                        print(f"      ... và {len(value)-3} mục khác")
                            else:
                                print(f"   📋 {key}: {value}")
        
        # In chi tiết XSS
        if self.results['xss_vulnerabilities']:
            print("\n" + "🎯 LỖI XSS PHÁT HIỆN:")
            print("-"*80)
            
            for i, xss in enumerate(self.results['xss_vulnerabilities'][:5], 1):
                print(f"\n{i}. [HIGH] XSS Reflected")
                print(f"   🔗 URL: {xss['url']}")
                print(f"   📌 Parameter: {xss['parameter']}")
                print(f"   🎯 Payload: {xss['payload'][:50]}...")
                print(f"   💡 ĐỀ XUẤT: Thực hiện input validation và output encoding")
        
        # In chi tiết Open Redirect
        if self.results['open_redirects']:
            print("\n" + "🔄 LỖI OPEN REDIRECT PHÁT HIỆN:")
            print("-"*80)
            
            for i, redirect in enumerate(self.results['open_redirects'][:3], 1):
                print(f"\n{i}. [MEDIUM] Open Redirect")
                print(f"   🔗 URL: {redirect['url']}")
                print(f"   📌 Parameter: {redirect['parameter']}")
                print(f"   🎯 Payload: {redirect['payload']}")
                print(f"   ➡️  Redirect to: {redirect['redirect_location'][:80]}...")
                print(f"   💡 ĐỀ XUẤT: Validate redirect URLs, chỉ cho phép redirect đến domains nội bộ")
        
        # In chi tiết Directory Listing
        if self.results['directory_listing']:
            print("\n" + "📁 LỖI DIRECTORY LISTING PHÁT HIỆN:")
            print("-"*80)
            
            for i, listing in enumerate(self.results['directory_listing'][:5], 1):
                print(f"\n{i}. [LOW] Directory Listing")
                print(f"   📁 Thư mục: {listing['directory']}")
                print(f"   🔗 URL: {listing['url']}")
                print(f"   💡 ĐỀ XUẤT: Vô hiệu hóa directory listing trong web server configuration")
        
        # In warnings
        if self.results['warnings']:
            print("\n" + "⚠️  CẢNH BÁO:")
            print("-"*80)
            
            unique_warnings = list(set(self.results['warnings']))
            for warning in unique_warnings[:10]:
                print(f"   • {warning}")
        
        # In recommendations
        if self.results['recommendations']:
            print("\n" + "💡 ĐỀ XUẤT CẢI THIỆN:")
            print("-"*80)
            
            unique_recs = list(set(self.results['recommendations']))
            for rec in unique_recs:
                print(f"   • {rec}")
        
        print("\n" + "="*80)
        print("✅ KẾT THÚC BÁO CÁO")
        print("="*80)


# Version đơn giản để test
if __name__ == "__main__":
    # Test cơ bản
    test_url = "http://testphp.vulnweb.com"
    
    print("="*80)
    print("🚀 BẮT ĐẦU QUÉT BẢO MẬT WEBSITE")
    print("="*80)
    
    scanner = BasicSecurityScanner(test_url)
    results = scanner.scan_all()
    
    # In thống kê cuối cùng
    print(f"\n📊 THỐNG KÊ CUỐI CÙNG:")
    print(f"   • Tổng lỗi phổ biến: {len(results['common_vulns'])}")
    print(f"   • Lỗi XSS: {len(results['xss_vulnerabilities'])}")
    print(f"   • Lỗi Open Redirect: {len(results['open_redirects'])}")
    print(f"   • Directory Listing: {len(results['directory_listing'])}")
    print(f"   • Cảnh báo: {len(results['warnings'])}")
    print(f"   • Đề xuất: {len(results['recommendations'])}")