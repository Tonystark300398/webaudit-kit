# Trong src/gui/main_window.py
import sys
import os
os.environ['QT_QPA_FONTDIR'] = 'C:/Windows/Fonts'
# BẠN THIẾU các imports sau:
from PyQt5.QtGui import *
from PyQt5.QtWidgets import *  
from PyQt5.QtCore import *       
import time
import requests
import subprocess
import json

# Fix path
current_dir = os.path.dirname(os.path.abspath(__file__))
src_dir = os.path.dirname(current_dir)
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)

# Import từ cùng package GUI
from gui.components.widgets import  MetricCard, SecurityCheckList, HeaderTable,ScanProgressBar, SecurityScoreProgress, InputPanel
from gui.components.advanced_panel import AdvancedScanPanel
from core.basic_security_service import check_headers,check_directory_listing,check_https,check_server_version
from core.status_service import check_status
from controllers.vulnerability_controller import CommonScanner
from ultis.report_generator import * 
from ultis.language_service import LanguageService
# Import BasicSecurityScanner
try:
    from src.core.vulnerability_service import CommonScanner
    BASIC_CHECK_AVAILABLE = True
except ImportError as e:
    print(f"Warning: Cannot import BasicSecurityScanner: {e}")
    BASIC_CHECK_AVAILABLE = False
class ScanThread(QThread):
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
            recommendations.append("- Thiết lập HTTPS (SSL Certificate)")
        
        if headers:
            missing = [h for h, v in headers.items() if not v]
            for header in missing:
                if header == "Strict-Transport-Security":
                    recommendations.append(f"- Thêm header: {header} (bảo vệ chuyển hướng HTTPS)")
                elif header == "Content-Security-Policy":
                    recommendations.append(f"- Thêm header: {header} (chống XSS)")
                else:
                    recommendations.append(f"- Thêm header: {header}")
        
        if dirs:
            recommendations.append("- Tắt Directory Listing trong server config")
        
        if server and '/' in server:
            recommendations.append("- Ẩn server version trong cấu hình")
        
        return recommendations
    
    def generate_warnings(self, https_check, headers, dirs, server):
        """Tạo cảnh báo bảo mật"""
        warnings = []
        
        if not https_check:
            warnings.append("- Không dùng HTTPS — Dữ liệu truyền đi không được mã hóa.")
        
        if headers:
            for key, value in headers.items():
                if value is None:
                    warnings.append(f"- Thiếu Header bảo mật: {key}")
        
        if dirs:
            warnings.append("- Directory Listing đang bật — Lộ cấu trúc thư mục và file nhạy cảm.")
        
        if server:
            warnings.append(f"- Lộ phiên bản máy chủ ({server}) — Dễ bị dò CVE đúng phiên bản.")
        
        if not warnings:
            return ["- Không phát hiện rủi ro nghiêm trọng."]
        
        return warnings

class BasicScanThread(QThread):
    """Thread để thực hiện quét nâng cao từ vulnerability_service.py"""
    scan_complete = pyqtSignal(dict, str)  # results, scan_type
    scan_error = pyqtSignal(str, str)  # error, scan_type
    scan_progress = pyqtSignal(str, str)  # message, scan_type
    
    def __init__(self, url, scan_type="all"):
        super().__init__()
        self.url = url
        self.scan_type = scan_type
        self.scanner = None
    
    def run(self):
        try:
            if not BASIC_CHECK_AVAILABLE:
                self.scan_error.emit("Module basic_check chưa được cài đặt!", self.scan_type)
                return
            
            self.scan_progress.emit(f"Đang khởi tạo scanner...", self.scan_type)
            
            # Tạo scanner
            self.scanner = CommonScanner(self.url)
            
            if self.scan_type == "all":
                self.scan_progress.emit("Đang quét tất cả tính năng...", self.scan_type)
                results = self.scanner.scan_all()
            elif self.scan_type == "common_vulns":
                self.scan_progress.emit("Đang quét lỗi phổ biến...", self.scan_type)
                self.scanner.common_vulnerabilities_scan()
                results = self.scanner.results
            elif self.scan_type == "xss":
                self.scan_progress.emit("Đang quét XSS cơ bản...", self.scan_type)
                self.scanner.basic_xss_scan()
                results = self.scanner.results
            elif self.scan_type == "open_redirect":
                self.scan_progress.emit("Đang quét Open Redirect...", self.scan_type)
                self.scanner.open_redirect_scan()
                results = self.scanner.results
            elif self.scan_type == "directory":
                self.scan_progress.emit("Đang quét Directory Listing...", self.scan_type)
                self.scanner.directory_listing_scan()
                results = self.scanner.results
            else:
                self.scan_error.emit(f"Loại quét không hợp lệ: {self.scan_type}", self.scan_type)
                return
            
            self.scan_complete.emit(results, self.scan_type)
            
        except Exception as e:
            self.scan_error.emit(f"Lỗi khi quét: {str(e)}", self.scan_type)
class WebsiteScannerApp(QMainWindow):
    def __init__(self,language_service=None):
        super().__init__()
        self.scan_results = {}

        # Khởi tạo LanguageService
        if language_service:
            self.lang_service = language_service
        else:
            # Fallback nếu không có language_service
            from src.ultis.language_service import LanguageService
            self.lang_service = LanguageService()
        
        self.update_ui_texts()
        self.initUI()
        # Kết nối signal
        self.lang_service.language_changed.connect(self.update_ui_texts)

        if hasattr(self.lang_service, 'language_changed') and hasattr(self, 'update_ui_texts'):
            try:
                self.lang_service.language_changed.connect(self.update_ui_texts)
            except:
                pass
    def save_language_preference(self, lang_code):
        """Lưu preference ngôn ngữ vào file config"""
        try:
            config_dir = os.path.join(os.path.expanduser("~"), ".cyberscanner")
            if not os.path.exists(config_dir):
                os.makedirs(config_dir)
            
            config_file = os.path.join(config_dir, "config.json")
            config = {"language": lang_code}
            
            with open(config_file, 'w', encoding='utf-8') as f:
                json.dump(config, f, ensure_ascii=False, indent=2)
                
        except Exception as e:
            print(f"Không thể lưu preference: {e}")

    def load_language_preference(self):
        """Tải preference ngôn ngữ từ file config"""
        try:
            config_file = os.path.join(os.path.expanduser("~"), ".cyberscanner", "config.json")
            if os.path.exists(config_file):
                with open(config_file, 'r', encoding='utf-8') as f:
                    config = json.load(f)
                    lang_code = config.get("language", "vi")
                    
                    # Chuyển ngôn ngữ nếu khác
                    if lang_code != self.lang_service.current_lang:
                        self.change_language(lang_code)
                        
        except Exception as e:
            print(f"Không thể tải preference: {e}")
    
    def tr(self, key: str, default: str = "") -> str:
        """
        Phương thức dịch thuật
        Nếu không tìm thấy key trong ngôn ngữ hiện tại -> trả về default
        """
        try:
            if hasattr(self, 'lang_service') and self.lang_service:
                # Luôn truyền default vào
                result = self.lang_service.get_text(key, default)
                return result
            return default
        except Exception as e:
            print(f"Lỗi dịch key '{key}': {e}")
            return default
        
    def change_language(self, lang_code):
        """Chuyển đổi ngôn ngữ ứng dụng"""
        try:
            if self.lang_service.switch_language(lang_code):
                print(f"Đã chuyển sang ngôn ngữ: {lang_code}")
                
                # Cập nhật UI
                self.update_ui_texts()
                
                # Cập nhật check state trong menu
                self.update_language_menu_checks(lang_code)
                
                # Hiển thị thông báo
                self.status_bar.showMessage(
                    f"Đã chuyển sang {self.lang_service.get_current_language_name()}"
                )
                
                # Lưu preference (nếu cần)
                self.save_language_preference(lang_code)
        except Exception as e:
            print(f"Lỗi khi chuyển ngôn ngữ: {e}")
            QMessageBox.warning(self, "Lỗi", f"Không thể chuyển ngôn ngữ: {str(e)}")

    def update_language_menu_checks(self, selected_lang):
        """Cập nhật trạng thái checked trong menu ngôn ngữ"""
        try:
            # Tìm menu Language
            for action in self.menuBar().actions():
                if "Language" in action.text() or "Ngôn ngữ" in action.text():
                    language_menu = action.menu()
                    if language_menu:
                        # Cập nhật tất cả actions trong menu
                        for menu_action in language_menu.actions():
                            # Kiểm tra xem action có chứa lang_code không
                            text = menu_action.text()
                            if f"({selected_lang})" in text:
                                menu_action.setChecked(True)
                            else:
                                menu_action.setChecked(False)
                    break
        except Exception as e:
            print(f"Lỗi cập nhật menu checks: {e}")

    def update_ui_texts(self):
        """Cập nhật tất cả text trong UI"""
        print(f"Cập nhật UI với ngôn ngữ mới: {self.lang_service.current_lang}")
        
        try:
            # Cập nhật window title
            self.setWindowTitle(self.tr("app.title", "🔐 CYBER SECURITY SCANNER"))
            
            # Cập nhật status bar
            self.status_bar.showMessage(self.tr("app.status.ready", "Ready - Enter URL and click Scan"))
            
            # Cập nhật tab names
            self.update_tab_names()
            
            # Cập nhật các group box titles
            self.update_group_box_titles()

            # Metric cards
            self.update_metric_cards()

            # Form labels
            self.update_form_labels()

            # 7. Security checkboxes
            self.update_security_checkboxes()
            
            # Cập nhật tất cả các components có phương thức update_texts
            self.update_all_components()
            
            # Cập nhật menu (nếu cần)
            self.update_menu_texts()

            # Input panel
            self.update_input_panel()
            
        except Exception as e:
            print(f"Lỗi khi cập nhật UI: {e}")
    
    def update_input_panel(self):
        """Cập nhật input panel"""
        if hasattr(self, 'input_panel'):
            try:
                # Cập nhật placeholder
                placeholder = self.tr("input_panel.placeholder", "Enter website URL (e.g., https://example.com)")
                self.input_panel.url_input.setPlaceholderText(placeholder)
                
                # Cập nhật nút scan
                scan_text = self.tr("input_panel.scan_button", "🔍 Security Scan")
                self.input_panel.scan_btn.setText(scan_text)
                
                # Cập nhật nút clear
                clear_text = self.tr("input_panel.clear_button", "🗑️ Clear")
                self.input_panel.clear_btn.setText(clear_text)
                
            except Exception as e:
                print(f"Lỗi cập nhật input panel: {e}")
    
    def update_security_checkboxes(self):
        """Cập nhật text của security checkboxes"""
        try:
            # Mapping theo file vi.json bạn cung cấp
            mapping = {
                "HTTPS": "security.checks.https",
                "HSTS": "security.checks.hsts",
                "X-Frame": "security.checks.xframe",
                "X-Content": "security.checks.xcontent",
                "CSP": "security.checks.csp",
                "Referrer-Policy": "security.checks.referrer",
                "Permissions-Policy": "security.checks.permissions",
                "X-XSS-Protection": "security.checks.xss_protection",
                "COOP": "security.checks.coop",
                "Directory": "security.checks.directory",
                "Server hidden": "security.checks.server",
                "Server ẩn": "security.checks.server"
            }
            
            # Tìm SecurityCheckList widget
            for widget in self.findChildren(QWidget):
                if isinstance(widget, SecurityCheckList):
                    # Cập nhật từng checkbox
                    for checkbox in widget.findChildren(QCheckBox):
                        text = checkbox.text()
                        if text in mapping:
                            translated = self.tr(mapping[text], text)
                            checkbox.setText(translated)
                    break
                    
        except Exception as e:
            print(f"Lỗi cập nhật security checkboxes: {e}")
    

    def update_metric_cards(self):
        """Cập nhật tiêu đề metric cards"""
        try:
            # Các metric cards
            cards = [
                (self.score_card, "overview.metrics.security_score"),
                (self.https_card, "overview.metrics.https"),
                (self.time_card, "overview.metrics.response_time"),
                (self.code_card, "overview.metrics.http_code")
            ]
            
            for card, key in cards:
                if card:
                    # Tìm QLabel trong card (giả sử title là QLabel đầu tiên)
                    labels = card.findChildren(QLabel)
                    if labels:
                        # Lấy default từ text hiện tại
                        current_text = labels[0].text()
                        translated = self.tr(key, current_text)
                        labels[0].setText(translated)
                        
        except Exception as e:
            print(f"Lỗi cập nhật metric cards: {e}")
    def update_form_labels(self):
        """Cập nhật labels trong form (URL:, Status:, etc.)"""
        try:
            # Mapping text hiện tại -> translation key
            mapping = {
                "URL:": "overview.url",
                "Online:": "overview.online",
                "Status:": "overview.online",
                "Trạng thái:": "overview.online",
                "Explanation:": "overview.explanation",
                "Giải thích:": "overview.explanation",
                
                # Server info labels
                "Server:": "security1.server",
                "Phiên bản:": "security1.version",
                "Version:": "security1.version",
                "Directory Listing:": "security1.directory_listing"
            }
            
            # Tìm tất cả QLabel
            for label in self.findChildren(QLabel):
                text = label.text()
                if text in mapping:
                    translated = self.tr(mapping[text], text)
                    label.setText(translated)
                    
        except Exception as e:
            print(f"Lỗi cập nhật form labels: {e}")
    def update_all_components(self):
        """Cập nhật text cho tất cả components"""
        if hasattr(self, 'score_card'):
            self.score_card.set_title(self.tr("overview.metrics.security_score", "SECURITY SCORE"))
    
        if hasattr(self, 'https_card'):
            self.https_card.set_title(self.tr("overview.metrics.https", "HTTPS"))
        
        if hasattr(self, 'time_card'):
            self.time_card.set_title(self.tr("overview.metrics.response_time", "RESPONSE TIME"))
        
        if hasattr(self, 'code_card'):
            self.code_card.set_title(self.tr("overview.metrics.http_code", "HTTP CODE"))
        
        # Cập nhật metric cards
        # metric_cards = [
        #     self.score_card, self.https_card, 
        #     self.time_card, self.code_card
        # ]
        metric_cards = [
        (self.score_card, "overview.metrics.security_score", "SECURITY SCORE"),
        (self.https_card, "overview.metrics.https", "HTTPS"),
        (self.time_card, "overview.metrics.response_time", "RESPONSE TIME"),
        (self.code_card, "overview.metrics.http_code", "HTTP CODE")
        ]
        
        for card,key,default in metric_cards:
            if card and hasattr(card, 'set_title'):
                try:
                    # card.update_texts(self.lang_service)
                    translated = self.tr(key, default)
                    card.set_title(translated)
                # except:
                #     pass
                except Exception as e:
                    print(f"Lỗi cập nhật metric card {key}: {e}")
        if hasattr(self, 'security_checks'):
            try:
                # Định nghĩa mapping cho các checkbox
                checkbox_mapping = {
                    'https': "security.checks.https",
                    'hsts': "security.checks.hsts",
                    'xframe': "security.checks.xframe",
                    'xcontent': "security.checks.xcontent",
                    'csp': "security.checks.csp",
                    'referrer': "security.checks.referrer",
                    'permissions': "security.checks.permissions",
                    'xss_protection': "security.checks.xss_protection",
                    'coop': "security.checks.coop",
                    'directory': "security.checks.directory",
                    'server': "security.checks.server"
                }
                if hasattr(self.security_checks, 'update_texts'):
                    self.security_checks.update_texts(self.lang_service)
                else:
                    # Fallback: cập nhật thủ công
                    print("SecurityCheckList không có update_texts, cần thêm!")
            except Exception as e:
                print(f"Lỗi cập nhật security checks: {e}")
        
        # Cập nhật advanced panel
        if hasattr(self, 'advanced_panel') and hasattr(self.advanced_panel, 'update_texts'):
            try:
                self.advanced_panel.update_texts(self.lang_service)
            except:
                pass
        
        # Cập nhật các group box trong tabs
        self.update_tab_widgets()

    def update_tab_widgets(self):
        """Cập nhật các widget trong tabs"""
        try:
            # Tab Overview - cập nhật form labels
            form_labels = {
                "URL:": "overview.url",
                "Online:": "overview.online", 
                "Explaination:": "overview.explanation",
                "Trạng thái:": "overview.online",
                "Giải thích:": "overview.explanation"
            }
            
            # Tìm tất cả QLabel trong overview tab
            overview_tab = self.tab_widget.widget(0)
            for label in self.overview_tab.findChildren(QLabel):
                text = label.text().strip()
                clean_text = text.rstrip(':').strip()
                if text in form_labels:
                    key = form_labels[text]
                    label.setText(self.tr(key, text))
                elif clean_text in form_labels:
                    key = form_labels[clean_text]
                    if text.endswith(':'):
                        label.setText(self.tr(key, clean_text) + ":")
                    else:
                        label.setText(self.tr(key, clean_text))
        except Exception as e:
            print(f"Lỗi cập nhật tab widgets: {e}")
            
            # Tab Security - form labels
            security_labels = {
                "Server:": "security.server",
                "Version:": "security.version",
                "Directory Listing:": "security.directory_listing"
            }
            
            for label in self.security_tab.findChildren(QLabel):
                text = label.text()
                if text in security_labels:
                    key = security_labels[text]
                    label.setText(self.tr(key, text))
                    
        except Exception as e:
            print(f"Lỗi cập nhật tab widgets: {e}")

    def update_tab_names(self):
        """Cập nhật tên các tab"""
        try:
            tab_names = [
                self.tr("tabs.overview", "Overview"),
                self.tr("tabs.security", "Security"),
                self.tr("tabs.comparison", "Comparison"),
                self.tr("tabs.details", "Details"),
                self.tr("tabs.basic_checks", "Common")
            ]
            
            for i, name in enumerate(tab_names):
                if i < self.tab_widget.count():
                    self.tab_widget.setTabText(i, name)
        except:
            pass
    def update_group_box_titles(self):
        """Cập nhật tiêu đề các group box"""
        title_mapping = {
        'statusGroup': 'overview.status_info',
        'checksGroup': 'overview.security_checks',
        'headersGroup': 'security.headers',
        'serverGroup': 'security.server_info',
        'scoreGroup': 'comparison.security_score',
        'comparisonGroup': 'comparison.compare_with_popular',
        'recommendationsGroup': 'comparison.recommendations',
        'summaryGroup': 'details.security_summary',
        'rawGroup': 'details.raw_data',
        'basicResultsGroup': 'basic_checks.results'
        }
        for widget in self.findChildren(QGroupBox):
            try:
                obj_name = widget.objectName()
                if obj_name in title_mapping:
                    # Lấy translation key từ mapping
                    key = title_mapping[obj_name]
                    
                    # Lấy default text từ title hiện tại
                    current_text = widget.title()
                    
                    # Dịch và cập nhật
                    translated = self.tr(key, current_text)
                    widget.setTitle(translated)
                elif not obj_name:  # Nếu không có objectName
                    # Fallback: dựa vào text hiện tại
                    current_text = widget.title()
                    # Mapping text hiện tại -> translation key
                    text_to_key = {
                        "STATUS INFORMATION": "overview.status_info",
                        "SECURITY CHECKS": "overview.security_checks",
                        "SECURITY HEADERS": "security.headers",
                        "🖥️ SERVER INFORMATION": "security.server_info",
                        "📈 SECURITY SCORE": "comparison.security_score",
                        "🔍 COMPARE WITH POPULAR WEBSITES": "comparison.compare_with_popular",
                        "💡 IMPROVEMENT RECOMMENDATIONS": "comparison.recommendations",
                        "⚠️ SECURITY WARNINGS SUMMARY": "details.security_summary",
                        "📄 RAW DATA": "details.raw_data",
                        "SCAN RESULTS": "basic_checks.results"
                    }

                    if current_text in text_to_key:
                        key = text_to_key[current_text]
                        translated = self.tr(key, current_text)
                        widget.setTitle(translated)
            except Exception as e:
                print(f"Lỗi cập nhật groupbox title: {e}")

        # Tìm và cập nhật tất cả QGroupBox
        # for widget in self.findChildren(QGroupBox):
        #     try:
        #         # Cố gắng map objectName đến translation key
        #         obj_name = widget.objectName().lower()
        #         if 'status' in obj_name:
        #             widget.setTitle(self.tr("overview.status_info", "STATUS INFORMATION"))
        #         elif 'check' in obj_name:
        #             widget.setTitle(self.tr("overview.security_checks", "SECURITY CHECKS"))
        #         elif 'header' in obj_name:
        #             widget.setTitle(self.tr("security.headers", "SECURITY HEADERS"))
        #         elif 'server' in obj_name:
        #             widget.setTitle(self.tr("security.server_info", "🖥️ SERVER INFORMATION"))
        #         elif 'score' in obj_name:
        #             widget.setTitle(self.tr("comparison.security_score", "📈 SECURITY SCORE"))
        #         elif 'compare' in obj_name:
        #             widget.setTitle(self.tr("comparison.compare_with_popular", "🔍 COMPARE WITH POPULAR WEBSITES"))
        #         elif 'recommendation' in obj_name:
        #             widget.setTitle(self.tr("comparison.recommendations", "💡 IMPROVEMENT RECOMMENDATIONS"))
        #         elif 'summary' in obj_name:
        #             widget.setTitle(self.tr("details.security_summary", "⚠️ SECURITY WARNINGS SUMMARY"))
        #         elif 'raw' in obj_name or 'data' in obj_name:
        #             widget.setTitle(self.tr("details.raw_data", "📄 RAW DATA"))
        #     except:
        #             pass
    def initUI(self):
        # ===== CẤU HÌNH FONT =====
        font = QFont()
        font.setFamily("Segoe UI")
        font.setPointSize(9)
        font.setWeight(QFont.Normal)
        QApplication.setFont(font)
        
        # ===== CẤU HÌNH CỬA SỔ =====
        self.setWindowTitle(self.tr("app.title", "🔐 CYBER SECURITY SCANNER | Website Vulnerability Assessment"))
        self.setGeometry(100, 100, 1000, 700)
        
        # ===== WIDGET TRUNG TÂM =====
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # ===== HEADER =====
        header = QLabel("🔐 CYBER SECURITY SCANNER")
        header.setAlignment(Qt.AlignCenter)
        header.setObjectName("header")
        header.setStyleSheet("""
            font-size: 24px;
            font-weight: 900;
            letter-spacing: 1.5px;
            padding: 15px;
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
            stop:0 #00e5ff, stop:0.3 #2979ff, stop:0.7 #aa00ff, stop:1 #00e676);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            border-bottom: 3px solid #1e3a5f;
            margin-bottom: 10px;
        """)
        main_layout.addWidget(header)
        
        # ===== INPUT PANEL =====
        self.input_panel = InputPanel(self.start_scan, self.clear_results)
        main_layout.addWidget(self.input_panel)
        
        # ===== PROGRESS BAR =====
        self.progress_bar = ScanProgressBar()
        main_layout.addWidget(self.progress_bar)
        
        # ===== TAB WIDGET =====
        self.tab_widget = QTabWidget()
        self.tab_widget.setObjectName("tabWidget")
        self.tab_widget.tabBar().setObjectName("customTabBar")
        self.tab_widget.setStyleSheet("""
            /* ===== TINH TẾ - IRON MAN INSPIRED ===== */
            
            /* Tab Widget Pane */
            QTabWidget::pane {
                border: 1px solid #e0e0e0;
                background: #f8f9fa;
                border-radius: 8px;
                margin-top: 3px;
            }
            
            /* Tab Bar */
            QTabBar#customTabBar {
                background: transparent;
                spacing: 0;
            }
            
            /* Normal Tab - Màu trung tính với viền tinh tế */
            QTabBar#customTabBar::tab {
                background: #ffffff;
                color: #5a5a5a;
                padding: 8px 16px;
                margin-right: 1px;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                font-size: 11px;
                font-weight: 500;
                min-width: 85px;
                min-height: 28px;
                border: 1px solid #e0e0e0;
                border-bottom: none;
            }
            
            /* Selected Tab - Iron Man Red nhẹ nhàng */
            QTabBar#customTabBar::tab:selected {
                background: #ffffff;
                color: #d32f2f;  /* Màu đỏ Iron Man nhưng nhẹ hơn */
                font-weight: 600;
                font-size: 11px;
                border: 1px solid #d32f2f;
                border-bottom: 2px solid #ffffff;
                border-top: 2px solid #d32f2f;
                
                /* Hiệu ứng nhẹ */
                box-shadow: 0 -2px 0 #d32f2f;
                margin-top: -1px;
            }
            
            /* Hover Tab - Gold highlight nhẹ */
            QTabBar#customTabBar::tab:hover {
                background: #fff8e1;  /* Màu vàng nhạt */
                color: #b26500;       /* Màu vàng đậm hơn */
                border: 1px solid #ffb300;
                border-bottom: none;
            }
            
            /* Active Tab (when clicked) */
            QTabBar#customTabBar::tab:pressed {
                background: #ffebee;  /* Màu đỏ nhạt */
                color: #c62828;
            }
            
            /* Disabled Tab */
            QTabBar#customTabBar::tab:disabled {
                background-color: #f5f5f5;
                color: #9e9e9e;
                border: 1px solid #e0e0e0;
            }
            
            /* Leftmost Tab */
            QTabBar#customTabBar::tab:first {
                margin-left: 2px;
            }
            
            /* Rightmost Tab */
            QTabBar#customTabBar::tab:last {
                margin-right: 2px;
            }
            
            /* Tab Bar Alignment */
            QTabWidget::tab-bar {
                alignment: left;
                left: 5px;
            }
            
            /* Scroll Buttons */
            QTabBar#customTabBar QToolButton {
                background: #ffffff;
                border: 1px solid #e0e0e0;
                border-radius: 3px;
                color: #5a5a5a;
            }
            
            QTabBar#customTabBar QToolButton:hover {
                background: #fff8e1;
                border: 1px solid #ffb300;
                color: #b26500;
            }
        """)
        self.input_panel.url_input.textChanged.connect(self.on_url_changed)

        # Tab 1: Tổng quan
        self.overview_tab = self.create_overview_tab()
        self.tab_widget.addTab(self.overview_tab, "Tổng quan")
        
        # Tab 2: Bảo mật
        self.security_tab = self.create_security_tab()
        self.tab_widget.addTab(self.security_tab, "Bảo mật")
        
        # Tab 3: So sánh
        self.comparison_tab = self.create_comparison_tab()
        self.tab_widget.addTab(self.comparison_tab, "So sánh")
        
        # Tab 4: Chi tiết
        self.details_tab = self.create_details_tab()
        self.tab_widget.addTab(self.details_tab, "Chi tiết")

        # Tab 5: Basic Checks (Quét nâng cao)
        self.basic_checks_tab = self.create_basic_checks_tab()
        self.tab_widget.addTab(self.basic_checks_tab, "Phổ biến")
        
        main_layout.addWidget(self.tab_widget)
        
        # ===== STATUS BAR =====
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage(self.tr("app.status.ready", "Ready - Enter URL and click Scan"))
        self.status_bar.setStyleSheet("""
            QStatusBar {
                font-size: 10px;
                font-weight: 400;
            }
        """)
        
        # ===== MENU BAR =====
        self.setup_menu()
        # CẬP NHẬT MENU TEXT NGAY SAU KHI TẠO
        self.update_menu_texts()  # <-- THÊM DÒNG NÀY
        # ===== LOAD LANGUAGE PREFERENCE =====
        self.load_language_preference()

    def create_overview_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # ===== METRICS GRID =====
        metrics_grid = QGridLayout()
        metrics_grid.setSpacing(8)
        
        # Card 1: Security Score
        # self.score_card = MetricCard(
        # self.tr("overview.metrics.security_score", "SECURITY SCORE"), 
        # "0", 
        # "#4CAF50"
        # )
        self.score_card = MetricCard(
        "SECURITY SCORE",  # TIẾNG ANH MẶC ĐỊNH
        "0", 
        "#4CAF50"
        )
        metrics_grid.addWidget(self.score_card, 0, 0)
        
        # Card 2: HTTPS Status
        # self.https_card = MetricCard(self.tr("overview.metrics.https", "HTTPS"), 
        # "❓", 
        # "#FF9800"
        # )
        self.https_card = MetricCard(
        "HTTPS",  # TIẾNG ANH MẶC ĐỊNH
        "❓", 
        "#FF9800"
        )
        metrics_grid.addWidget(self.https_card, 0, 1)
        
        # Card 3: Response Time
        # self.time_card = MetricCard(
        # self.tr("overview.metrics.response_time", "RESPONSE TIME"), 
        # "0ms", 
        # "#2196F3"
        # )
        self.time_card = MetricCard(
        "RESPONSE TIME",  # TIẾNG ANH MẶC ĐỊNH
        "0ms", 
        "#2196F3"
        )
        metrics_grid.addWidget(self.time_card, 0, 2)
        
        # Card 4: HTTP Code
        # self.code_card = MetricCard(
        # self.tr("overview.metrics.http_code", "HTTP CODE"), 
        # "---", 
        # "#9C27B0"
        # )
        self.code_card = MetricCard(
        "HTTP CODE",  # TIẾNG ANH MẶC ĐỊNH
        "---", 
        "#9C27B0"
        )
        metrics_grid.addWidget(self.code_card, 0, 3)
        
        layout.addLayout(metrics_grid)
        
        # ===== STATUS INFORMATION =====
        status_group = QGroupBox(self.tr("overview.status_info", "STATUS INFORMATION"))
        status_group.setObjectName("statusGroup")
        status_group.setMaximumHeight(150)
        status_layout = QFormLayout()
        status_layout.setVerticalSpacing(8)
        status_layout.setLabelAlignment(Qt.AlignRight)
        
        self.url_label = QLabel(self.tr("Chưa có dữ liệu", "No data"))
        self.url_label.setWordWrap(True)
        self.online_label = QLabel(self.tr("Chưa có dữ liệu", "No data"))
        self.status_explanation = QLabel(self.tr("Chưa có dữ liệu", "No data"))
        self.status_explanation.setWordWrap(True)

        label_style = """
        QLabel {
            color: #263238;      /* Blue Grey 900 */
            font-size: 12px;
            font-weight: 500;
            background: transparent;
        }
        """
        self.url_label.setStyleSheet(label_style)
        self.online_label.setStyleSheet(label_style)
        self.status_explanation.setStyleSheet(label_style)
        
        for i in range(status_layout.rowCount()):
            item = status_layout.itemAt(i, QFormLayout.LabelRole)
            if item and item.widget():
                item.widget().setStyleSheet("color: #4fc3f7; font-weight: 600; font-size: 12px;")
    
        # status_layout.addRow(
        # self.tr("overview.url", "URL:"), 
        # self.url_label
        # )
        # status_layout.addRow(
        #     self.tr("overview.online", "Online:"), 
        #     self.online_label
        # )
        # status_layout.addRow(
        #     self.tr("overview.explanation", "Explanation:"), 
        #     self.status_explanation
        # )
        status_layout.addRow("URL:", self.url_label)
        status_layout.addRow("Status:", self.online_label)
        status_layout.addRow("Explanation:", self.status_explanation)

        status_group.setLayout(status_layout)
        layout.addWidget(status_group)
        layout.addSpacing(20)
        
        # ===== SECURITY CHECKS =====
        checks_group = QGroupBox(self.tr("overview.security_checks", "SECURITY CHECKS"))
        checks_group.setObjectName("checksGroup")
        checks_group.setMaximumHeight(150)
        self.security_checks = SecurityCheckList()
        checks_layout = QVBoxLayout()
        checks_layout.addWidget(self.security_checks)
        checks_group.setLayout(checks_layout)
        layout.addWidget(checks_group)
        
        layout.addStretch()
        
        return widget
    
    def create_security_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # ===== HEADERS TABLE =====
        headers_group = QGroupBox(self.tr("security.headers", "SECURITY HEADERS"))
        headers_layout = QVBoxLayout()
        
        self.headers_table = HeaderTable()
        headers_layout.addWidget(self.headers_table)
        headers_group.setLayout(headers_layout)
        layout.addWidget(headers_group)
        
        # ===== SERVER INFORMATION =====
        server_group = QGroupBox(self.tr("security.server_info", "🖥️ SERVER INFORMATION"))
        server_group.setObjectName("serverGroup")
        server_layout = QFormLayout()
        
        self.server_label = QLabel(self.tr("Chưa có dữ liệu", "No data"))
        self.server_version_label = QLabel(self.tr("Chưa có dữ liệu", "No data"))
        self.directory_listing_label = QLabel(self.tr("Chưa có dữ liệu", "No data"))
        
        server_layout.addRow(
        self.tr("security.server", "Server:"), 
        self.server_label
        )
        server_layout.addRow(
            self.tr("security.version", "Version:"), 
            self.server_version_label
        )
        server_layout.addRow(
            self.tr("security.directory_listing", "Directory Listing:"), 
            self.directory_listing_label
        )
        
        server_group.setLayout(server_layout)
        layout.addWidget(server_group)
        
        return widget
    
    def create_comparison_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # ===== SECURITY SCORE PROGRESS =====
        # score_group = QGroupBox("📈 ĐIỂM BẢO MẬT")
        score_group = QGroupBox(self.tr("comparison.security_score", "📈 SECURITY SCORE"))
        score_group.setObjectName("scoreGroup")
        score_layout = QVBoxLayout()
        
        self.score_progress = SecurityScoreProgress()
        score_layout.addWidget(self.score_progress)
        
        # Score details
        # self.score_details_label = QLabel("Điểm: 0/100 (0%)")
        self.score_details_label = QLabel(self.tr("Điểm: 0/100 (0%)", "Score: 0/100 (0%)"))
        self.score_details_label.setAlignment(Qt.AlignCenter)
        score_layout.addWidget(self.score_details_label)
        
        # Benchmark
        self.benchmark_label = QLabel(self.tr("Mức độ: Chưa có dữ liệu", "Level: No data"))
        # self.benchmark_label = QLabel("Mức độ: Chưa có dữ liệu")
        self.benchmark_label.setAlignment(Qt.AlignCenter)
        score_layout.addWidget(self.benchmark_label)
        
        score_group.setLayout(score_layout)
        layout.addWidget(score_group)
        
        # ===== COMPARISON WITH POPULAR SITES =====
        comparison_group = QGroupBox(self.tr("comparison.compare_with_popular", "🔍 COMPARE WITH POPULAR WEBSITES"))
        comparison_group.setObjectName("comparisonGroup")
        # comparison_group = QGroupBox("🔍 SO SÁNH VỚI WEBSITE PHỔ BIẾN")
        comparison_layout = QVBoxLayout()
        
        self.comparison_list = QListWidget()
        comparison_layout.addWidget(self.comparison_list)
        
        comparison_group.setLayout(comparison_layout)
        layout.addWidget(comparison_group)
        
        # ===== RECOMMENDATIONS =====
        recommendations_group = QGroupBox(self.tr("comparison.recommendations", "💡 IMPROVEMENT RECOMMENDATIONS"))
        recommendations_group.setObjectName("recommendationsGroup")
        # recommendations_group = QGroupBox("💡 ĐỀ XUẤT CẢI THIỆN")
        recommendations_layout = QVBoxLayout()
        
        self.recommendations_text = QTextEdit()
        self.recommendations_text.setReadOnly(True)
        self.recommendations_text.setPlaceholderText(
        self.tr("comparison.recommendations_placeholder", "Recommendations will appear here after scanning...")
        )
        # self.recommendations_text.setPlaceholderText("Đề xuất sẽ hiển thị ở đây sau khi quét...")
        self.recommendations_text.setMaximumHeight(120)

        recommendations_layout.addWidget(self.recommendations_text)
        recommendations_group.setLayout(recommendations_layout)
        layout.addWidget(recommendations_group)
        
        return widget
    
    def create_details_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # ===== SECURITY SUMMARY =====
        summary_group = QGroupBox(self.tr("details.security_summary", "⚠️ SECURITY WARNINGS SUMMARY"))
        summary_group.setObjectName("summaryGroup")
        # summary_group = QGroupBox("⚠️ TỔNG HỢP CẢNH BÁO")
        summary_layout = QVBoxLayout()
        
        self.warnings_text = QTextEdit()
        self.warnings_text.setReadOnly(True)
        self.warnings_text.setPlaceholderText(
        self.tr("details.warnings_placeholder", "Security warnings will appear here...")
        )
        # self.warnings_text.setPlaceholderText("Cảnh báo bảo mật sẽ hiển thị ở đây...")
        self.warnings_text.setMaximumHeight(150)
        
        summary_layout.addWidget(self.warnings_text)
        summary_group.setLayout(summary_layout)
        layout.addWidget(summary_group)
        
        # ===== RAW DATA =====
        # raw_group = QGroupBox("📄 DỮ LIỆU THÔ")
        raw_group = QGroupBox(self.tr("details.raw_data", "📄 RAW DATA"))
        raw_group.setObjectName("rawGroup") 

        raw_layout = QVBoxLayout()
        
        self.raw_data_text = QTextEdit()
        self.raw_data_text.setReadOnly(True)
        self.raw_data_text.setPlaceholderText(
        self.tr("details.raw_data_placeholder", "Raw data will appear here...")
        )
        # self.raw_data_text.setPlaceholderText("Dữ liệu thô sẽ hiển thị ở đây...")
        self.raw_data_text.setMaximumHeight(200)

        raw_layout.addWidget(self.raw_data_text)
        raw_group.setLayout(raw_layout)
        layout.addWidget(raw_group)
        
        return widget
    
    
    def clear_basic_checks_results(self):
        """Xóa tất cả kết quả basic checks"""
        # Khởi tạo nếu chưa có
        if not hasattr(self, 'basic_check_results'):
            self.basic_check_results = {}
    
        # Xóa dữ liệu
        self.basic_check_results.clear()
        
        # Xóa nội dung text widget
        if hasattr(self, 'basic_results_text'):
            self.basic_results_text.clear()
            # Thêm thông báo sau khi xóa
            self.basic_results_text.setPlaceholderText("Kết quả quét sẽ hiển thị ở đây...")
    
        # Reset advanced panel
        if hasattr(self, 'advanced_panel'):
            self.advanced_panel.clear_results()
        
        # Hiển thị thông báo thành công
        msg_box = QMessageBox(self)
        msg_box.setWindowTitle("Thành công")
        
        html_content = """
        <html>
        <body style="color: black; font-family: Arial, sans-serif;">
            <div style="font-size: 11pt; margin-bottom: 10px;">
                <span style="font-weight: bold; color: #4CAF50;">✓ ĐÃ XÓA KẾT QUẢ</span>
            </div>
            <div style="font-size: 10pt; color: #424242;">
                Tất cả kết quả quét đã được xóa thành công.
            </div>
        </body>
        </html>
        """
        
        msg_box.setText(html_content)
        msg_box.setTextFormat(Qt.RichText)
        msg_box.setIcon(QMessageBox.NoIcon)
        msg_box.setStandardButtons(QMessageBox.Ok)
    
        msg_box.setStyleSheet("""
            QMessageBox {
                background-color: white;
            }
            QPushButton {
                background-color: #4CAF50;
                color: white;
                border: none;
                padding: 8px 20px;
                border-radius: 4px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #45a049;
            }
        """)
    
        msg_box.exec_()
    
        self.status_bar.showMessage("Đã xóa tất cả kết quả basic checks")
    def start_basic_scan(self, url, scan_type):
        """Bắt đầu quét nâng cao từ basic_check """
        if not url or not url.strip():
            QMessageBox.warning(self, "Lỗi", "Vui lòng nhập URL trước!")
            return
        
        # Khởi tạo nếu chưa có
        if not hasattr(self, 'basic_check_results'):
            self.basic_check_results = {}
    
        # Cập nhật panel trạng thái
        if hasattr(self, 'advanced_panel'):
            self.advanced_panel.set_scan_progress(scan_type, True)
        
        # Tạo thread
        self.basic_scan_thread = BasicScanThread(url, scan_type)
        self.basic_scan_thread.scan_complete.connect(self.on_basic_scan_complete)
        self.basic_scan_thread.scan_error.connect(self.on_basic_scan_error)
        self.basic_scan_thread.scan_progress.connect(self.on_basic_scan_progress)
        self.basic_scan_thread.start()

    def on_basic_scan_complete(self, results, scan_type):
        """Xử lý khi quét nâng cao hoàn tất - PHƯƠNG THỨC CÒN THIẾU"""
        # Khởi tạo nếu chưa có
        if not hasattr(self, 'basic_check_results'):
            self.basic_check_results = {}
    
        # Lưu kết quả
        self.basic_check_results[scan_type] = results
        
        # Cập nhật panel
        if hasattr(self, 'advanced_panel'):
            self.advanced_panel.set_scan_progress(scan_type, False)
            self.advanced_panel.update_scan_results(scan_type, results)
        
        # Hiển thị kết quả chi tiết
        self.display_basic_check_results(results, scan_type)
    
        # Chuyển sang tab Basic Checks (index 4)
        self.tab_widget.setCurrentIndex(4)
        
        # Hiển thị thông báo
        scan_names = {
            "common_vulns": "lỗi phổ biến",
            "xss": "XSS",
            "open_redirect": "Open Redirect",
            "directory": "Directory Listing"
        }
    
        name = scan_names.get(scan_type, "quét")
        msg_box = QMessageBox(self)
        msg_box.setWindowTitle("Hoàn thành")
        # QMessageBox.information(self, "Hoàn thành", f"Đã quét xong {name}!")
        # Tạo nội dung HTML với style
        html_content = f"""
        <html>
        <body style="color: black; font-family: Arial, sans-serif;">
            <div style="font-size: 11pt; margin-bottom: 10px;">
                <span style="font-weight: bold; color: #2E7D32;">✓ QUÉT HOÀN TẤT</span>
            </div>
            <div style="font-size: 10pt; color: #424242; line-height: 1.4;">
                Đã hoàn thành quét <b>{name}</b><br>
                URL: <span style="color: #1565C0;">{results.get('url', 'N/A')[:50]}...</span>
            </div>
        </body>
        </html>
        """
        msg_box.setText(html_content)
        msg_box.setTextFormat(Qt.RichText)  # Cho phép hiển thị HTML
        
        # Đặt icon thành NoIcon để không hiển thị icon mặc định
        msg_box.setIcon(QMessageBox.NoIcon)
        
        # Chỉ có nút OK
        msg_box.setStandardButtons(QMessageBox.Ok)
         # Style cho QMessageBox
        msg_box.setStyleSheet("""
            QMessageBox {
                background-color: white;
                font-family: "Segoe UI", Arial;
            }
            QMessageBox QLabel {
                color: black;
            }
            QPushButton {
            background-color: #4CAF50;
            color: white;
            border: none;
            padding: 8px 16px;
            border-radius: 4px;
            font-weight: bold;
            min-width: 80px;
            }
            QPushButton:hover {
            background-color: #45a049;
            }
        """)
        # Hiển thị message box
        msg_box.exec_()
    def on_basic_scan_error(self, error_msg, scan_type):
        """Xử lý lỗi khi quét nâng cao - PHƯƠNG THỨC CÒN THIẾU"""
        if hasattr(self, 'advanced_panel'):
            self.advanced_panel.set_scan_progress(scan_type, False)
    
        QMessageBox.critical(self, "Lỗi quét", f"{error_msg}\n\nLoại quét: {scan_type}")

    def on_basic_scan_progress(self, message, scan_type):
        """Cập nhật tiến độ quét - PHƯƠNG THỨC CÒN THIẾU"""
        self.status_bar.showMessage(f"{scan_type}: {message}")

    def display_basic_check_results(self, results, scan_type):
        """Hiển thị kết quả quét nâng cao - Phiên bản đơn giản"""
        if not hasattr(self, 'basic_results_text'):
            return
        
        current_text = self.basic_results_text.toPlainText()
        new_content = []
        
        # Thêm separator nếu đã có nội dung
        if current_text:
            new_content.append(current_text)
            new_content.append("\n" + "="*60 + "\n")
        
        # Thêm kết quả mới
        new_content.append(f"【{scan_type.upper()}】 Kết quả quét")
        new_content.append(f"URL: {results.get('url', 'N/A')}")
        new_content.append(f"Thời gian: {results.get('scan_time', 'N/A')}")
        new_content.append("-"*40)
    
        # Thêm chi tiết theo loại quét
        if scan_type == "common_vulns":
            vulns = results.get('common_vulns', [])
            new_content.append(f"Lỗi phổ biến: {len(vulns)}")
            for vuln in vulns:
                new_content.append(f"• {vuln.get('type', 'Unknown')}: {vuln.get('description', '')}")
    
        elif scan_type == "xss":
            xss_vulns = results.get('xss_vulnerabilities', [])
            new_content.append(f"Lỗi XSS: {len(xss_vulns)}")
            for xss in xss_vulns[:3]:  # Chỉ hiển thị 3 lỗi đầu
                new_content.append(f"• Parameter: {xss.get('parameter', 'N/A')}")
        
        elif scan_type == "open_redirect":
            redirects = results.get('open_redirects', [])
            new_content.append(f"Lỗi Open Redirect: {len(redirects)}")
        
        elif scan_type == "directory":
            listings = results.get('directory_listing', [])
            new_content.append(f"Directory Listing: {len(listings)}")
            for listing in listings[:3]:
                new_content.append(f"• {listing.get('directory', 'N/A')}")
    
        # Hiển thị
        self.basic_results_text.setPlainText("\n".join(new_content))
    def update_menu_texts(self):
        """Cập nhật text cho menu"""
        try:
            # Tìm và cập nhật từng menu
            for action in self.menuBar().actions():
                text = action.text()
                
                # File menu
                if "📁" in text or "File" in text:
                    action.setText(self.tr("menu.file", "📁 File"))
                
                # Help menu
                elif "❓" in text or "Help" in text:
                    action.setText(self.tr("menu.help", "❓ Help"))
                
                # Language menu
                elif "🌐" in text or "Language" in text or "Ngôn ngữ" in text:
                    action.setText(self.tr("menu.language", "🌐 Language"))
        
            # Cập nhật các action trong submenus
            self.update_submenu_texts()
            
        except Exception as e:
            print(f"Lỗi cập nhật menu texts: {e}")

    def update_submenu_texts(self):
        """Cập nhật text cho các action trong submenu"""
        try:
            for action in self.menuBar().actions():
                menu = action.menu()
                if menu:
                    # File menu actions
                    if "📁" in action.text() or "File" in action.text():
                        for menu_action in menu.actions():
                            text = menu_action.text()
                            if "New Scan" in text or "Quét mới" in text:
                                menu_action.setText(self.tr("menu.new_scan", "New Scan"))
                            elif "Export Report" in text or "Xuất báo cáo" in text:
                                menu_action.setText(self.tr("menu.export_report", "Export Report..."))
                            elif "Exit" in text or "Thoát" in text:
                                menu_action.setText(self.tr("menu.exit", "Exit"))
                    
                    # Help menu actions
                    elif "❓" in action.text() or "Help" in action.text():
                        for menu_action in menu.actions():
                            text = menu_action.text()
                            if "About" in text or "Giới thiệu" in text:
                                menu_action.setText(self.tr("menu.about", "About"))
        except Exception as e:
            print(f"Lỗi cập nhật submenu texts: {e}")
    def setup_menu(self):
        menubar = self.menuBar()
        menubar.setNativeMenuBar(False)
        
        # File menu
        file_menu = menubar.addMenu("📁 File")
        
        # new_action = QAction("Quét mới", self)
        new_action = QAction(self.tr("menu.new_scan", "New Scan"), self)
        new_action.triggered.connect(self.new_scan)
        file_menu.addAction(new_action)
        
        # export_action = QAction("Xuất báo cáo...", self)
        export_action = QAction(self.tr("menu.export_report", "Export Report..."), self)
        export_action.triggered.connect(self.export_report)
        file_menu.addAction(export_action)
        
        file_menu.addSeparator()
        
        # exit_action = QAction("Thoát", self)
        exit_action = QAction(self.tr("menu.exit", "Exit"), self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # Help menu
        help_menu = menubar.addMenu("❓ Help")
        
        # about_action = QAction("Giới thiệu", self)
        about_action = QAction(self.tr("menu.about", "About"), self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)

        language_menu = menubar.addMenu("🌐 Language")
    
        # Tạo submenu cho mỗi ngôn ngữ
        available_langs = self.lang_service.get_available_languages()
        for lang_code, lang_name in available_langs.items():
            lang_action = QAction(f"{lang_name} ({lang_code})", self)
            lang_action.setCheckable(True)
            lang_action.setChecked(lang_code == self.lang_service.current_lang)
            
            # Tạo lambda closure để giữ giá trị lang_code
            lang_action.triggered.connect(
                lambda checked, code=lang_code: self.change_language(code)
            )
            
            language_menu.addAction(lang_action)
        
    # ===== CORE SCANNING LOGIC =====
    
    def start_scan(self):
        url = self.input_panel.get_url()
        if not url:
            QMessageBox.warning(self, "⚠️ Cảnh báo", "Vui lòng nhập URL để quét!")
            return
    
        # Disable UI during scan
        self.set_ui_enabled(False)
    
        # Animated progress bar for security scan
        self.progress_bar.start_animation()
    
        self.status_bar.showMessage(f"🔍 Đang quét bảo mật: {url}...")
    
        # Security scan animation
        self.scan_animation = QPropertyAnimation(self.input_panel.scan_btn, b"geometry")
        self.scan_animation.setDuration(500)
        self.scan_animation.setStartValue(self.input_panel.scan_btn.geometry())
        self.scan_animation.setKeyValueAt(0.5, QRect(
            self.input_panel.scan_btn.x() - 3, 
            self.input_panel.scan_btn.y() - 3,
            self.input_panel.scan_btn.width() + 6, 
            self.input_panel.scan_btn.height() + 6
        ))
        self.scan_animation.setEndValue(self.input_panel.scan_btn.geometry())
        self.scan_animation.setLoopCount(2)
        self.scan_animation.start()
    
        # Run scan in thread
        self.scan_thread = ScanThread(url)
        self.scan_thread.scan_complete.connect(self.on_scan_complete)
        self.scan_thread.scan_error.connect(self.on_scan_error)
        self.scan_thread.start()
        
    def on_scan_complete(self, results):
        """Xử lý kết quả quét hoàn tất"""
        self.scan_results = results
        # Cập nhật Advanced Panel với URL
        if hasattr(self, 'advanced_panel'):
            self.advanced_panel.set_current_url(results.get('url', ''))
        # Cập nhật UI
        self.update_overview_tab(results)
        self.update_security_tab(results)
        self.update_comparison_tab(results)
        self.update_details_tab(results)
        
        # Reset UI
        self.set_ui_enabled(True)
        self.progress_bar.setVisible(False)
        self.status_bar.showMessage(f"Hoàn thành quét {results['url']}")
        
        # Switch to overview tab
        self.tab_widget.setCurrentIndex(0)
        # Hiển thị thông báo quét hoàn tất (SCAN CHÍNH)
        msg_box = QMessageBox(self)
        msg_box.setWindowTitle("Hoàn thành")
        # Tính điểm bảo mật
        score = results.get('score', 0)
        url = results.get('url', 'N/A')
        # Xác định mức độ bảo mật
        if score >= 80:
            status_text = "🟢 BẢO MẬT TỐT"
            status_color = "#2E7D32"
        elif score >= 60:
            status_text = "🟡 BẢO MẬT KHÁ"
            status_color = "#F9A825"
        else:
            status_text = "🔴 CẦN CẢI THIỆN"
            status_color = "#C62828"
        html_content = f"""
        <html>
        <body style="color: black; font-family: Arial, sans-serif;">
            <div style="font-size: 11pt; margin-bottom: 10px;">
                <span style="font-weight: bold; color: #1565C0;">✓ QUÉT HOÀN TẤT</span>
            </div>
            <div style="font-size: 10pt; color: #424242; line-height: 1.4;">
                <b>URL:</b> <span style="color: #0D47A1;">{url[:40]}...</span><br>
                <b>Điểm bảo mật:</b> <span style="font-weight: bold; color: {status_color};">{score}/100</span><br>
                <b>Trạng thái:</b> <span style="color: {status_color}; font-weight: bold;">{status_text}</span>
            </div>
            <div style="margin-top: 10px; font-size: 9pt; color: #757575; border-top: 1px solid #E0E0E0; padding-top: 8px;">
                 Kết quả đã được hiển thị trong các tab
            </div>
        </body>
        </html>
        """
        msg_box.setText(html_content)
        msg_box.setTextFormat(Qt.RichText)
        msg_box.setIcon(QMessageBox.NoIcon)
        msg_box.setStandardButtons(QMessageBox.Ok)

        msg_box.setStyleSheet("""
        QMessageBox {
            background-color: white;
        }
        QPushButton {
            background-color: #2196F3;
            color: white;
            border: none;
            padding: 8px 16px;
            border-radius: 4px;
            font-weight: bold;
            min-width: 80px;
        }
         QPushButton:hover {
            background-color: #1976D2;
        }
    """)
        msg_box.exec_()
        # Cập nhật Advanced Panel với URL
        if hasattr(self, 'advanced_panel'):
            self.advanced_panel.set_current_url(results.get('url', ''))
    
    def on_scan_error(self, error_msg):
        QMessageBox.critical(self, "Lỗi", f"Quét thất bại:\n{error_msg}")
        self.set_ui_enabled(True)
        self.progress_bar.setVisible(False)
        self.status_bar.showMessage("Quét thất bại")
    
    def update_overview_tab(self, results):
        """Cập nhật tab tổng quan"""
        # Cập nhật metrics cards
        self.score_card.set_value(f"{results.get('score', 0)}")
        
        https_text = "✅" if results.get('https') else "❌"
        self.https_card.set_value(https_text)
        
        response_time = results.get('response_time', 0)
        if isinstance(response_time, float):
            response_time = int(response_time)
        self.time_card.set_value(f"{response_time}ms")
        self.code_card.set_value(str(results.get('http_code', '---')))
        
        # Cập nhật thông tin trạng thái
        self.url_label.setText(results.get('url', 'N/A'))
        
        online_text = "✅ ONLINE" if results.get('online', False) else "❌ OFFLINE"
        self.online_label.setText(online_text)
        
        # Giải thích status code
        http_code = results.get('http_code', 0)
        status_explanation = self.explain_status_code(http_code)
        self.status_explanation.setText(status_explanation)
        
        # Cập nhật security checks
        checks = results.get('security_checks', {})
        self.security_checks.update_checks(checks)
    
    def update_security_tab(self, results):
        """Cập nhật tab bảo mật"""
        # Cập nhật headers table
        headers = results.get('headers', {})
        self.headers_table.update_data(headers)
        
        # Cập nhật server info
        server = results.get('server', 'Không xác định')
        self.server_label.setText(server)
        
        # Server version warning
        if server and server != "Không xác định":
            warning = f"⚠️ {self.explain_server_version(server)}"
            self.server_version_label.setText(warning)
        else:
            self.server_version_label.setText("✅ Ẩn (tốt)")
        
        # Directory listing
        dirs = results.get('directory_listing', [])
        if dirs:
            dir_text = f"❌ PHÁT HIỆN ({len(dirs)})\n" + "\n".join(dirs[:3])
            if len(dirs) > 3:
                dir_text += f"\nvà {len(dirs)-3} thư mục khác..."
            self.directory_listing_label.setText(dir_text)
        else:
            self.directory_listing_label.setText("✅ KHÔNG PHÁT HIỆN")
    
    def update_comparison_tab(self, results):
        """Cập nhật tab so sánh"""
        score = results.get('score', 0)
        
        # Update progress bar
        self.score_progress.update_score(score)
        
        # Update score details
        total_pts = results.get('total_points', 100)
        achieved_pts = results.get('achieved_points', 0)
        self.score_details_label.setText(f"Điểm: {achieved_pts}/{total_pts} ({score}%)")
        
        # Update benchmark
        benchmark = self.get_security_benchmark(score)
        self.benchmark_label.setText(f"Mức độ: {benchmark}")
        
        # Update comparison list
        self.comparison_list.clear()
        comparisons = self.compare_with_popular_sites(score)
        for comparison in comparisons:
            item = QListWidgetItem(comparison)
            self.comparison_list.addItem(item)
        
        # Update recommendations
        recommendations = results.get('recommendations', [])
        if recommendations:
            rec_text = "\n".join([f"• {rec}" for rec in recommendations])
            self.recommendations_text.setPlainText(rec_text)
        else:
            self.recommendations_text.setPlainText("🎉 Website của bạn có bảo mật tốt!\nTiếp tục duy trì và cập nhật thường xuyên.")
    
    def update_details_tab(self, results):
        """Cập nhật tab chi tiết"""
        # Security warnings
        warnings = results.get('warnings', [])
        if warnings:
            warnings_text = "\n".join(warnings)
            self.warnings_text.setPlainText(warnings_text)
        else:
            self.warnings_text.setPlainText("🔐 Không phát hiện rủi ro nghiêm trọng.")
        
        # Raw data (JSON format)
        raw_data = json.dumps(results, indent=2, ensure_ascii=False)
        self.raw_data_text.setPlainText(raw_data)
    def on_url_changed(self):
        """Khi URL input thay đổi"""
        url = self.input_panel.get_url()
        if hasattr(self, 'advanced_panel'):
            self.advanced_panel.set_current_url(url)
    # ===== HELPER FUNCTIONS =====
    
    def explain_status_code(self, code):
        """Giải thích ý nghĩa mã HTTP status"""
        status_explanations = {
            200: "✅ THÀNH CÔNG - Website hoạt động tốt",
            301: "🔄 CHUYỂN HƯỚNG - Website đã chuyển sang URL khác",
            302: "🔄 CHUYỂN HƯỚNG TẠM THỜI",
            400: "❌ LỖI YÊU CẦU - Request không hợp lệ",
            401: "❌ CHƯA XÁC THỰC - Cần đăng nhập",
            403: "❌ BỊ CẤM - Không có quyền truy cập",
            404: "❌ KHÔNG TÌM THẤY - Trang không tồn tại",
            500: "🔥 LỖI SERVER - Máy chủ gặp sự cố",
            502: "🔥 LỖI GATEWAY - Gateway không phản hồi",
            503: "🔥 DỊCH VỤ KHÔNG KHẢ DỤNG - Server quá tải",
            504: "🔥 GATEWAY TIMEOUT - Gateway hết thời gian chờ"
        }
        return status_explanations.get(code, f"❓ MÃ LẠ: {code}")
    
    def explain_security_header(self, header_name):
        explanations = {
            "Strict-Transport-Security":
            "Không có HSTS → Trình duyệt không ép dùng HTTPS, dễ bị nghe lén khi bị chuyển về HTTP.",
            "X-Frame-Options":
            "Không có X-Frame-Options → Website có thể bị nhúng vào trang giả mạo để lừa người dùng bấm nhầm (clickjacking).",
            "X-Content-Type-Options":
            "Không có X-Content-Type-Options → Trình duyệt có thể hiểu sai loại file, tăng nguy cơ chạy mã độc.",
            "Content-Security-Policy":
            "Không có CSP → Website dễ bị chèn mã độc (XSS) từ script bên ngoài.",
        }
        return explanations.get(header_name, "Không có giải thích cho header này.")
    
    def explain_server_version(self, server):
        return (
            f"Server để lộ phiên bản ({server}) → Hacker có thể tìm CVE đúng phiên bản để khai thác."
            " Nên ẩn version hoặc dùng server_tokens off."
        )
    
    def get_security_benchmark(self, score):
        """So sánh điểm với các mức chuẩn"""
        benchmarks = {
            "🟢 RẤT TỐT": 95,
            "🟢 CAO": 85,
            "🔵 TRUNG BÌNH CAO": 75,
            "🟡 TRUNG BÌNH": 65,
            "🟠 THẤP": 50,
            "🔴 RẤT THẤP": 30,
            "⚫ KHÔNG BẢO MẬT": 0
        }
        
        for level, min_score in benchmarks.items():
            if score >= min_score:
                return level
        
        return "⚫ KHÔNG BẢO MẬT"
    
    def compare_with_popular_sites(self, score):
        """So sánh với các website phổ biến"""
        popular_sites_scores = {
            # 🚀 TECH & SOCIAL MEDIA
            "https://github.com": 95,
            "https://facebook.com": 85,
            "https://google.com": 80,
            "https://microsoft.com": 88,
            "https://apple.com": 92,
            "https://twitter.com": 83,
            "https://linkedin.com": 87,
            "https://instagram.com": 84,
            "https://youtube.com": 86,
            "https://whatsapp.com": 89,
            "https://telegram.org": 91,
            "https://discord.com": 88,
            "https://slack.com": 90,
            "https://zoom.us": 87,
            "https://tiktok.com": 82,
            "https://reddit.com": 81,
            "https://pinterest.com": 79,
            "https://snapchat.com": 83,
            
            # 💻 DEVELOPMENT & TECH
            "https://stackoverflow.com": 93,
            "https://gitlab.com": 92,
            "https://docker.com": 94,
            "https://kubernetes.io": 96,
            "https://python.org": 97,
            "https://nodejs.org": 95,
            "https://reactjs.org": 94,
            "https://vuejs.org": 93,
            "https://angular.io": 92,
            "https://npmjs.com": 89,
            "https://postman.com": 91,
            
            # 🛒 E-COMMERCE
            "https://amazon.com": 88,
            "https://ebay.com": 85,
            "https://shopify.com": 90,
            "https://aliexpress.com": 82,
            "https://taobao.com": 81,
            "https://jd.com": 83,
            "https://bestbuy.com": 84,
            "https://walmart.com": 83,
            
            # 📰 NEWS & MEDIA
            "https://bbc.com": 89,
            "https://cnn.com": 87,
            "https://nytimes.com": 90,
            "https://reuters.com": 91,
            "https://bloomberg.com": 92,
            "https://theguardian.com": 88,
            
            # 🏦 FINANCE & BANKING
            "https://paypal.com": 94,
            "https://stripe.com": 96,
            "https://wise.com": 93,
            "https://vietcombank.com.vn": 78,
            "https://bidv.com.vn": 76,
            "https://techcombank.com": 79,
            
            # 🎓 EDUCATION
            "https://coursera.org": 91,
            "https://udemy.com": 89,
            "https://edx.org": 92,
            "https://khanacademy.org": 93,
            
            # ☁️ CLOUD SERVICES
            "https://aws.amazon.com": 97,
            "https://azure.microsoft.com": 96,
            "https://cloud.google.com": 98,
            "https://digitalocean.com": 95,
            "https://heroku.com": 92,
            
            # 🇻🇳 VIETNAMESE SITES
            "https://vnexpress.net": 75,
            "https://dantri.com.vn": 72,
            "https://zingnews.vn": 73,
            "https://thanhnien.vn": 74,
            "https://tiki.vn": 80,
            "https://shopee.vn": 79,
            "https://lazada.vn": 78,
            "https://fpt.com.vn": 82,
            "https://vng.com.vn": 83,
            
            # 📊 GOVERNMENT & ORG
            "https://gov.vn": 85,
            "https://who.int": 94,
            "https://un.org": 92,
            
            # 🔧 SECURITY SITES (mức điểm cao)
            "https://securityheaders.com": 99,
            "https://ssllabs.com": 98,
            "https://hackerone.com": 97,
            "https://bugcrowd.com": 96,
            
            # 📈 BENCHMARKS
            "Website trung bình": 65,
            "Website yếu (HTTP only)": 30,
            "Website tốt (cơ bản)": 75,
            "Website rất tốt": 85,
            "Website xuất sắc": 95
        }

        comparisons = []
        
        # Phân loại
        better_sites = []
        similar_sites = []
        worse_sites = []
        
        for site, site_score in popular_sites_scores.items():
            diff = score - site_score
            
            if diff > 10:
                better_sites.append((site, site_score, diff))
            elif diff > -5:
                similar_sites.append((site, site_score, diff))
            else:
                worse_sites.append((site, site_score, diff))
        
        # Sắp xếp theo độ chênh lệch
        better_sites.sort(key=lambda x: x[2], reverse=True)  # Chênh lệch lớn nhất trước
        worse_sites.sort(key=lambda x: x[2])  # Chênh lệch âm nhỏ nhất trước (kém ít nhất)
        similar_sites.sort(key=lambda x: abs(x[2]))  # Gần 0 nhất trước
        
        # Xây dựng kết quả
        result = []
        
        # 1. Thêm website tốt hơn (nếu có)
        if better_sites:
            site, their_score, diff = better_sites[0]
            if diff > 20:
                result.append(f"✅ Tốt hơn nhiều so với {site} ({their_score} điểm)")
            else:
                result.append(f"✓ Tốt hơn {site} ({their_score} điểm)")
        
        # 2. Thêm website tương đương
        if similar_sites:
            site, their_score, diff = similar_sites[0]
            result.append(f"≈ Tương đương {site} ({their_score} điểm)")
        
        # 3. Thêm website kém hơn
        if worse_sites:
            site, their_score, diff = worse_sites[0]
            if diff < -20:
                result.append(f"⚠️ Cần cải thiện so với {site} ({their_score} điểm)")
            else:
                result.append(f"✗ Kém hơn {site} ({their_score} điểm)")
        
        # Đảm bảo có ít nhất 2 kết quả
        if len(result) < 2 and worse_sites and len(worse_sites) > 1:
            site, their_score, diff = worse_sites[1]
            result.append(f"✗ Kém hơn {site} ({their_score} điểm)")
        
        return result[:3]  # Giới hạn 3 kết quả
        
    # ===== UI UTILITIES =====
    
    def set_ui_enabled(self, enabled):
        """Bật/tắt các control UI"""
        self.input_panel.set_scan_button_enabled(enabled)
        self.input_panel.clear_btn.setEnabled(enabled)
        self.input_panel.url_input.setEnabled(enabled)
    
    def clear_results(self):
        """Xóa kết quả hiện tại"""
        self.scan_results = {}
        
        # Reset overview
        self.score_card.set_value("0")
        self.https_card.set_value("❓")
        self.time_card.set_value("0ms")
        self.code_card.set_value("---")
        
        self.url_label.setText("Chưa có dữ liệu")
        self.online_label.setText("Chưa có dữ liệu")
        self.status_explanation.setText("Chưa có dữ liệu")
        
        # Reset security checks
        self.security_checks.update_checks({})
        
        # Reset security tab
        self.headers_table.setRowCount(0)
        self.server_label.setText("Chưa có dữ liệu")
        self.server_version_label.setText("Chưa có dữ liệu")
        self.directory_listing_label.setText("Chưa có dữ liệu")
        
        # Reset comparison tab
        self.score_progress.update_score(0)
        self.score_details_label.setText("Điểm: 0/100 (0%)")
        self.benchmark_label.setText("Mức độ: Chưa có dữ liệu")
        self.comparison_list.clear()
        self.recommendations_text.clear()
        
        # Reset details tab
        self.warnings_text.clear()
        self.raw_data_text.clear()
        
        # Clear URL input
        self.input_panel.clear_url()
        
        self.status_bar.showMessage("Đã xóa kết quả. Sẵn sàng quét mới.")
    
    def new_scan(self):
        """Bắt đầu quét mới"""
        self.clear_results()
    def export_report(self):
        """Xuất báo cáo - GỌI TỪ GUI"""
        if not self.scan_results:
            QMessageBox.warning(self, "Không có dữ liệu", "Vui lòng quét website trước!")
            return
        
        # Hiển thị hộp thoại chọn file
        file_path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Lưu báo cáo",
            "",
            "PDF Files (*.pdf);;HTML Files (*.html);;JSON Files (*.json);;Text Files (*.txt)"
        )
        
        if file_path:
            try:
                # Xác định loại file
                if file_path.endswith('.pdf'):
                    file_type = 'pdf'
                elif file_path.endswith('.html'):
                    file_type = 'html'
                elif file_path.endswith('.json'):
                    file_type = 'json'
                else:
                    file_type = 'txt'
                
                # Tạo ReportExporter và xuất file
                exporter = ReportExporter(self.scan_results, self)
                success = exporter.export_report(file_path, file_type)
                
                if success:
                    # Hiển thị thông báo thành công
                    success_msg = f"✅ Đã xuất báo cáo thành công!\n\n"
                    success_msg += f"📄 File: {os.path.basename(file_path)}\n"
                    success_msg += f"📁 Đường dẫn: {file_path}\n"
                    success_msg += f"📏 Kích thước: {os.path.getsize(file_path):,} bytes"
                    
                    # Tạo message box
                    msg_box = QMessageBox(self)
                    msg_box.setWindowTitle("Export Successful")
                    # Sử dụng HTML với style màu đen
                    msg_box.setText(
                        "<html>"
                        "<body style='color: black;'>"
                        "<span style='font-size: 8pt; font-weight: bold;'>Xuất file PDF thành công!</span><br><br>"
                        f"<span style='color: #333333;'>Tên file: {os.path.basename(file_path)}</span>"
                        "</body>"
                        "</html>"
                        
                    )
                    # KHÔNG có icon mặc định
                    msg_box.setIcon(QMessageBox.NoIcon)
                    
                    # Chỉ có nút OK
                    msg_box.setStandardButtons(QMessageBox.Ok)
                    
                    response = msg_box.exec_()
                    
                    if response == 0:  # Nút "Mở thư mục"
                        # Mở thư mục chứa file
                        if sys.platform == 'win32':
                            os.startfile(os.path.dirname(file_path))
                        elif sys.platform == 'darwin':  # macOS
                            subprocess.call(['open', os.path.dirname(file_path)])
                        else:  # Linux
                            subprocess.call(['xdg-open', os.path.dirname(file_path)])
                else:
                    QMessageBox.critical(self, "Lỗi", "Xuất báo cáo thất bại!")
                    
            except Exception as e:
                QMessageBox.critical(self, "Lỗi", f"Xuất báo cáo thất bại:\n{str(e)}")
    
    def create_basic_checks_tab(self):
        """Tạo tab Basic Checks cho quét nâng cao - Phiên bản đơn giản"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)
    
        # ===== THÔNG BÁO NẾU BASIC_CHECK KHÔNG CÓ SẴN =====
        if not BASIC_CHECK_AVAILABLE:
            warning_label = QLabel(
            self.tr("basic_checks.no_module", "⚠️ Module basic_check not available!")
            )
            warning_label.setAlignment(Qt.AlignCenter)
            warning_label.setWordWrap(True)
            warning_label.setStyleSheet("""
                QLabel {
                    color: #ff9800;
                    font-size: 12px;
                    font-weight: bold;
                    padding: 20px;
                    border: 2px dashed #ff9800;
                    border-radius: 10px;
                    background-color: rgba(255, 152, 0, 0.1);
                }
            """)
            layout.addWidget(warning_label)
            layout.addStretch()
            return widget
    
        # ===== PANEL QUÉT NÂNG CAO =====
        self.advanced_panel = AdvancedScanPanel()
        layout.addWidget(self.advanced_panel)
        
        # ===== KẾT QUẢ QUÉT =====
        # results_group = QGroupBox("KẾT QUẢ QUÉT")
        results_group = QGroupBox(self.tr("basic_checks.results", "SCAN RESULTS"))
        results_group.setObjectName("basicResultsGroup")
        results_layout = QVBoxLayout()
    
        # Chỉ cần 1 text edit cho tất cả kết quả
        self.basic_results_text = QTextEdit()
        self.basic_results_text.setReadOnly(True)
        self.basic_results_text.setPlaceholderText(
        self.tr("basic_checks.results_placeholder", "Scan results will appear here...")
    )
        # self.basic_results_text.setPlaceholderText("Kết quả quét sẽ hiển thị ở đây...")
        self.basic_results_text.setMaximumHeight(300)
    
        results_layout.addWidget(self.basic_results_text)
        results_group.setLayout(results_layout)
        layout.addWidget(results_group)
    
        # ===== NÚT ĐIỀU KHIỂN =====
         # Tạo layout container để căn giữa
        button_container = QWidget()
        button_layout = QHBoxLayout(button_container)
        button_layout.setContentsMargins(0, 0, 0, 0)
        
        # Thêm stretch trước để đẩy nút vào giữa
        button_layout.addStretch()

        button_layout = QHBoxLayout()
        
        # clear_btn = QPushButton("🗑️ Xóa kết quả")
        clear_btn = QPushButton(self.tr("basic_checks.clear_results", "🗑️ Clear Results"))
        clear_btn.setObjectName("secondaryButton")

        clear_btn.clicked.connect(self.clear_basic_checks_results)
        button_layout.addWidget(clear_btn)
        clear_btn.setFixedWidth(120)  # Đặt chiều rộng cố định
        clear_btn.setMinimumHeight(35)  # Đặt chiều cao
        clear_btn.clicked.connect(self.clear_basic_checks_results)
        button_layout.addWidget(clear_btn)

         # Thêm stretch sau để đẩy nút vào giữa
        button_layout.addStretch()
        
        layout.addWidget(button_container)

        # Kết nối signals từ AdvancedScanPanel
        if hasattr(self, 'advanced_panel'):
            self.advanced_panel.scanBasicChecks.connect(lambda url: self.start_basic_scan(url, "common_vulns"))
            self.advanced_panel.scanXSS.connect(lambda url: self.start_basic_scan(url, "xss"))
            self.advanced_panel.scanOpenRedirect.connect(lambda url: self.start_basic_scan(url, "open_redirect"))
            self.advanced_panel.scanDirectoryListing.connect(lambda url: self.start_basic_scan(url, "directory"))
    
        # Khởi tạo lưu trữ kết quả
        self.basic_check_results = {}
        
        return widget
    def show_about(self):
        QMessageBox.about(self, "Giới thiệu",
            "<h2>Website Security Scanner Pro</h2>"
            "<p>Phiên bản: 1.0.0</p>"
            "<p>Công cụ quét bảo mật website chuyên nghiệp</p>"
            "<p>Phát triển với PyQt5</p>"
            "<p>© 2025 - Website Security Scanner</p>")
