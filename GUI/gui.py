import os
os.environ['QT_QPA_FONTDIR'] = 'C:/Windows/Fonts'
import sys
import time
import json
import subprocess
import datetime

# THÊM THƯ MỤC CHA VÀO PATH
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)  # Thư mục cha (WEBSITE-SCANNER)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from PyQt5.QtWidgets import *
from PyQt5.QtCore import *
from PyQt5.QtGui import *

# Import TỪ PACKAGE GUI
from components import (
    MetricCard,
    SecurityCheckList,
    HeaderTable,
    ScanProgressBar,
    SecurityScoreProgress,
    InputPanel
)
from themes import get_security_theme

# Import các module scanner khác
import requests
from Status_checker.status import check_status
from Security.security import check_https, check_headers, check_directory_listing, check_server_version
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


class WebsiteScannerApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.scan_results = {}
        self.initUI()
        
    def initUI(self):
        # ===== CẤU HÌNH FONT =====
        font = QFont()
        font.setFamily("Segoe UI")
        font.setPointSize(9)
        font.setWeight(QFont.Normal)
        QApplication.setFont(font)
        
        # ===== CẤU HÌNH CỬA SỔ =====
        self.setWindowTitle("🛡️ SECURITY SCANNER PRO v1.0 | Website Vulnerability Assessment")
        self.setGeometry(100, 100, 1000, 700)
        self.setStyleSheet(get_security_theme())
        
        # ===== WIDGET TRUNG TÂM =====
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # ===== HEADER =====
        header = QLabel("🔐 CYBER SECURITY SCANNER PRO")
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
            /* Tab Widget */
            QTabWidget::pane {
                border: 2px solid #1e3a5f;
                background: rgba(13, 27, 49, 0.95);
                border-radius: 10px;
                margin-top: 5px;
            }
             /* Tab Bar */
            QTabBar#customTabBar {
                background: transparent;
                spacing: 1px;
            }
            /* Individual Tabs */
            QTabBar#customTabBar::tab {
                background-color: #1e3a5f;
                color: #90caf9;
                padding: 3px 8px;          /* Rất nhỏ: 3px 8px */
                margin-right: 1px;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                font-size: 8px;            /* Rất nhỏ: 8px */
                font-weight: 500;
                text-transform: uppercase;
                letter-spacing: 0.2px;
                min-width: 60px;           /* Đặt chiều rộng tối thiểu */
                min-height: 20px;          /* Đặt chiều cao tối thiểu */
            }
            /* Selected Tab */
            QTabBar#customTabBar::tab:selected {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #1565c0, stop:1 #0d47a1);
                color: white;
                border-bottom: 2px solid #00e5ff;
                font-weight: 600;
                font-size: 8.5px;          /* Hơi lớn hơn một chút khi chọn */
            }
            /* Hover Tab */
            QTabBar#customTabBar::tab:hover {
                background-color: #283593;
                color: #e3f2fd;
            }
            
            /* Disabled Tab */
            QTabBar#customTabBar::tab:disabled {
                background-color: #546e7a;
                color: #b0bec5;
            }
        """)
        
        # Tab 1: Tổng quan
        self.overview_tab = self.create_overview_tab()
        self.tab_widget.addTab(self.overview_tab, "📊 Tổng quan")
        
        # Tab 2: Bảo mật
        self.security_tab = self.create_security_tab()
        self.tab_widget.addTab(self.security_tab, "🛡️ Bảo mật")
        
        # Tab 3: So sánh
        self.comparison_tab = self.create_comparison_tab()
        self.tab_widget.addTab(self.comparison_tab, "📈 So sánh")
        
        # Tab 4: Chi tiết
        self.details_tab = self.create_details_tab()
        self.tab_widget.addTab(self.details_tab, "🔍 Chi tiết")
        
        main_layout.addWidget(self.tab_widget)
        
        # ===== STATUS BAR =====
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Sẵn sàng - Nhập URL và nhấn Quét")
        self.status_bar.setStyleSheet("""
            QStatusBar {
                font-size: 10px;
                font-weight: 400;
            }
        """)
        
        # ===== MENU BAR =====
        self.setup_menu()
    
    def create_overview_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # ===== METRICS GRID =====
        metrics_grid = QGridLayout()
        metrics_grid.setSpacing(8)
        
        # Card 1: Security Score
        self.score_card = MetricCard("ĐIỂM BẢO MẬT", "0", "#4CAF50")
        metrics_grid.addWidget(self.score_card, 0, 0)
        
        # Card 2: HTTPS Status
        self.https_card = MetricCard("HTTPS", "❓", "#FF9800")
        metrics_grid.addWidget(self.https_card, 0, 1)
        
        # Card 3: Response Time
        self.time_card = MetricCard("THỜI GIAN", "0ms", "#2196F3")
        metrics_grid.addWidget(self.time_card, 0, 2)
        
        # Card 4: HTTP Code
        self.code_card = MetricCard("HTTP CODE", "---", "#9C27B0")
        metrics_grid.addWidget(self.code_card, 0, 3)
        
        layout.addLayout(metrics_grid)
        
        # ===== STATUS INFORMATION =====
        status_group = QGroupBox("📡 THÔNG TIN TRẠNG THÁI")
        status_group.setMaximumHeight(150)
        status_layout = QFormLayout()
        status_layout.setVerticalSpacing(8)
        status_layout.setLabelAlignment(Qt.AlignRight)
        
        self.url_label = QLabel("Chưa có dữ liệu")
        self.url_label.setWordWrap(True)
        self.online_label = QLabel("Chưa có dữ liệu")
        self.status_explanation = QLabel("Chưa có dữ liệu")
        self.status_explanation.setWordWrap(True)

        label_style = """
            QLabel {
                color: #e3f2fd !important;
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
    
        status_layout.addRow("URL:", self.url_label)
        status_layout.addRow("Online:", self.online_label)
        status_layout.addRow("Giải thích:", self.status_explanation)
        
        status_group.setLayout(status_layout)
        layout.addWidget(status_group)
        layout.addSpacing(20)
        
        # ===== SECURITY CHECKS =====
        checks_group = QGroupBox("✅ KIỂM TRA BẢO MẬT")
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
        headers_group = QGroupBox("🛡️ SECURITY HEADERS")
        headers_layout = QVBoxLayout()
        
        self.headers_table = HeaderTable()
        headers_layout.addWidget(self.headers_table)
        headers_group.setLayout(headers_layout)
        layout.addWidget(headers_group)
        
        # ===== SERVER INFORMATION =====
        server_group = QGroupBox("🖥️ THÔNG TIN SERVER")
        server_layout = QFormLayout()
        
        self.server_label = QLabel("Chưa có dữ liệu")
        self.server_version_label = QLabel("Chưa có dữ liệu")
        self.directory_listing_label = QLabel("Chưa có dữ liệu")
        
        server_layout.addRow("Server:", self.server_label)
        server_layout.addRow("Version:", self.server_version_label)
        server_layout.addRow("Directory Listing:", self.directory_listing_label)
        
        server_group.setLayout(server_layout)
        layout.addWidget(server_group)
        
        return widget
    
    def create_comparison_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # ===== SECURITY SCORE PROGRESS =====
        score_group = QGroupBox("📈 ĐIỂM BẢO MẬT")
        score_layout = QVBoxLayout()
        
        self.score_progress = SecurityScoreProgress()
        score_layout.addWidget(self.score_progress)
        
        # Score details
        self.score_details_label = QLabel("Điểm: 0/100 (0%)")
        self.score_details_label.setAlignment(Qt.AlignCenter)
        score_layout.addWidget(self.score_details_label)
        
        # Benchmark
        self.benchmark_label = QLabel("Mức độ: Chưa có dữ liệu")
        self.benchmark_label.setAlignment(Qt.AlignCenter)
        score_layout.addWidget(self.benchmark_label)
        
        score_group.setLayout(score_layout)
        layout.addWidget(score_group)
        
        # ===== COMPARISON WITH POPULAR SITES =====
        comparison_group = QGroupBox("🔍 SO SÁNH VỚI WEBSITE PHỔ BIẾN")
        comparison_layout = QVBoxLayout()
        
        self.comparison_list = QListWidget()
        comparison_layout.addWidget(self.comparison_list)
        
        comparison_group.setLayout(comparison_layout)
        layout.addWidget(comparison_group)
        
        # ===== RECOMMENDATIONS =====
        recommendations_group = QGroupBox("💡 ĐỀ XUẤT CẢI THIỆN")
        recommendations_layout = QVBoxLayout()
        
        self.recommendations_text = QTextEdit()
        self.recommendations_text.setReadOnly(True)
        self.recommendations_text.setPlaceholderText("Đề xuất sẽ hiển thị ở đây sau khi quét...")
        self.recommendations_text.setMaximumHeight(120)

        recommendations_layout.addWidget(self.recommendations_text)
        recommendations_group.setLayout(recommendations_layout)
        layout.addWidget(recommendations_group)
        
        return widget
    
    def create_details_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # ===== SECURITY SUMMARY =====
        summary_group = QGroupBox("⚠️ TỔNG HỢP CẢNH BÁO")
        summary_layout = QVBoxLayout()
        
        self.warnings_text = QTextEdit()
        self.warnings_text.setReadOnly(True)
        self.warnings_text.setPlaceholderText("Cảnh báo bảo mật sẽ hiển thị ở đây...")
        self.warnings_text.setMaximumHeight(150)
        
        summary_layout.addWidget(self.warnings_text)
        summary_group.setLayout(summary_layout)
        layout.addWidget(summary_group)
        
        # ===== RAW DATA =====
        raw_group = QGroupBox("📄 DỮ LIỆU THÔ")
        raw_layout = QVBoxLayout()
        
        self.raw_data_text = QTextEdit()
        self.raw_data_text.setReadOnly(True)
        self.raw_data_text.setPlaceholderText("Dữ liệu thô sẽ hiển thị ở đây...")
        self.raw_data_text.setMaximumHeight(200)

        raw_layout.addWidget(self.raw_data_text)
        raw_group.setLayout(raw_layout)
        layout.addWidget(raw_group)
        
        return widget
    
    def setup_menu(self):
        menubar = self.menuBar()
        menubar.setNativeMenuBar(False)
        
        # File menu
        file_menu = menubar.addMenu("📁 File")
        
        new_action = QAction("Quét mới", self)
        new_action.triggered.connect(self.new_scan)
        file_menu.addAction(new_action)
        
        export_action = QAction("Xuất báo cáo...", self)
        export_action.triggered.connect(self.export_report)
        file_menu.addAction(export_action)
        
        file_menu.addSeparator()
        
        exit_action = QAction("Thoát", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # Help menu
        help_menu = menubar.addMenu("❓ Help")
        
        about_action = QAction("Giới thiệu", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)
    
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
            "🟢 RẤT TỐT": 90,
            "🟡 KHÁ": 70,
            "🟠 TRUNG BÌNH": 50,
            "🔴 YẾU": 30,
            "⚫ RẤT YẾU": 0
        }
        
        for level, min_score in benchmarks.items():
            if score >= min_score:
                return level
        
        return "⚫ RẤT YẾU"
    
    def compare_with_popular_sites(self, score):
        """So sánh với các website phổ biến"""
        popular_sites_scores = {
            "https://github.com": 95,
            "https://facebook.com": 85,
            "https://google.com": 80,
            "https://microsoft.com": 88,
            "https://apple.com": 92,
            "Website trung bình": 65,
            "Website yếu (HTTP only)": 30
        }
        
        comparisons = []
        for site, site_score in popular_sites_scores.items():
            diff = score - site_score
            if diff > 10:
                comparisons.append(f"✓ Tốt hơn {site}")
            elif diff > 0:
                comparisons.append(f"≈ Tương đương {site}")
            elif diff > -10:
                comparisons.append(f"≈ Kém hơn {site} một chút")
            else:
                comparisons.append(f"✗ Kém hơn {site} nhiều")
        
        return comparisons[:3]
    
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
        """Xuất báo cáo"""
        if not self.scan_results:
            QMessageBox.warning(self, "Không có dữ liệu", "Vui lòng quét website trước!")
            return
    
        # Thêm option PDF vào file dialog
        file_path, selected_filter = QFileDialog.getSaveFileName(
            self, 
            "Lưu báo cáo", 
            "", 
            "PDF Files (*.pdf);;HTML Files (*.html);;JSON Files (*.json);;Text Files (*.txt)"
        )
    
        if file_path:
            try:
                # Xử lý theo loại file
                if file_path.endswith('.pdf'):
                    self.export_pdf_report(file_path)
                elif file_path.endswith('.json'):
                    with open(file_path, 'w', encoding='utf-8') as f:
                        json.dump(self.scan_results, f, indent=2, ensure_ascii=False)
                elif file_path.endswith('.html'):
                    self.export_html_report(file_path)
                else:
                    # Text format
                    with open(file_path, 'w', encoding='utf-8') as f:
                        f.write(f"BÁO CÁO BẢO MẬT WEBSITE\n")
                        f.write(f"Thời gian: {time.strftime('%H:%M:%S %d/%m/%Y')}\n")
                        f.write(f"URL: {self.scan_results.get('url', 'N/A')}\n")
                        f.write(f"Điểm bảo mật: {self.scan_results.get('score', 0)}/100\n")
                        f.write("\n---\n")
            
                # Hiển thị thông báo thành công
                success_msg = f"✅ Đã xuất báo cáo thành công!\n\n"
                success_msg += f"📄 File: {os.path.basename(file_path)}\n"
                success_msg += f"📁 Đường dẫn: {file_path}\n"
                success_msg += f"📏 Kích thước: {os.path.getsize(file_path):,} bytes"
            
                msg_box = QMessageBox(self)
                msg_box.setIcon(QMessageBox.Information)
                msg_box.setWindowTitle("Thành công")
                msg_box.setText(success_msg)
            
                # Thêm nút mở thư mục
                msg_box.addButton("Mở thư mục", QMessageBox.ActionRole)
                msg_box.addButton("OK", QMessageBox.AcceptRole)
            
                response = msg_box.exec_()
            
                if response == 0:  # Nút "Mở thư mục"
                    # Mở thư mục chứa file
                    if sys.platform == 'win32':
                        os.startfile(os.path.dirname(file_path))
                    elif sys.platform == 'darwin':  # macOS
                        subprocess.call(['open', os.path.dirname(file_path)])
                    else:  # Linux
                        subprocess.call(['xdg-open', os.path.dirname(file_path)])
                
            except Exception as e:
                QMessageBox.critical(self, "Lỗi", f"Xuất báo cáo thất bại:\n{str(e)}")
    

    # def export_pdf_report(self, file_path):
    #     """Xuất báo cáo PDF"""
    #     try:
    #         from reportlab.lib.pagesizes import A4
    #         from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
    #         from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    #         from reportlab.lib.units import inch
    #         from reportlab.lib import colors
    #         from reportlab.lib.enums import TA_CENTER, TA_LEFT
    #         from reportlab.pdfgen import canvas
    #         import datetime
        
    #         # Tạo document
    #         doc = SimpleDocTemplate(file_path, pagesize=A4)
    #         story = []
        
    #         # Styles
    #         styles = getSampleStyleSheet()
        
    #         # Custom styles
    #         title_style = ParagraphStyle(
    #             'CustomTitle',
    #             parent=styles['Heading1'],
    #             fontSize=24,
    #             textColor=colors.HexColor('#4CAF50'),
    #             spaceAfter=30,
    #             alignment=TA_CENTER
    #         )
        
    #         heading_style = ParagraphStyle(
    #             'CustomHeading',
    #             parent=styles['Heading2'],
    #             fontSize=16,
    #             textColor=colors.HexColor('#2196F3'),
    #             spaceAfter=12,
    #             spaceBefore=20
    #         )
            
    #         normal_style = ParagraphStyle(
    #             'CustomNormal',
    #             parent=styles['Normal'],
    #             fontSize=10,
    #             textColor=colors.black,
    #             spaceAfter=6
    #         )
        
    #         # Tiêu đề
    #         title = Paragraph("🔐 BÁO CÁO BẢO MẬT WEBSITE", title_style)
    #         story.append(title)
            
    #         # Thông tin cơ bản
    #         story.append(Paragraph(f"<b>Thời gian:</b> {time.strftime('%H:%M:%S %d/%m/%Y')}", normal_style))
    #         story.append(Paragraph(f"<b>URL:</b> {self.scan_results.get('url', 'N/A')}", normal_style))
    #         story.append(Spacer(1, 20))
            
    #         # 1. TỔNG QUAN
    #         story.append(Paragraph("📊 TỔNG QUAN", heading_style))
        
    #         # Tạo table cho tổng quan
    #         overview_data = [
    #             ['Thông số', 'Giá trị', 'Trạng thái'],
    #             ['Điểm bảo mật', f"{self.scan_results.get('score', 0)}/100", 
    #             self.get_score_status(self.scan_results.get('score', 0))],
    #             ['HTTPS', 'Có' if self.scan_results.get('https') else 'Không', 
    #             '✅' if self.scan_results.get('https') else '❌'],
    #             ['HTTP Code', str(self.scan_results.get('http_code', '---')), 
    #             self.get_http_status(self.scan_results.get('http_code', 0))],
    #             ['Thời gian phản hồi', f"{self.scan_results.get('response_time', 0)}ms", 
    #             '✅ Tốt' if self.scan_results.get('response_time', 1000) < 1000 else '⚠️ Chậm'],
    #             ['Trạng thái', 'ONLINE' if self.scan_results.get('online') else 'OFFLINE', 
    #             '✅' if self.scan_results.get('online') else '❌']
    #         ]
        
    #         overview_table = Table(overview_data, colWidths=[2*inch, 2*inch, 1.5*inch])
    #         overview_table.setStyle(TableStyle([
    #             ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#4CAF50')),
    #             ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
    #             ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
    #             ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
    #             ('FONTSIZE', (0, 0), (-1, 0), 12),
    #             ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
    #             ('BACKGROUND', (0, 1), (-1, -1), colors.white),
    #             ('GRID', (0, 0), (-1, -1), 1, colors.grey),
    #             ('FONTSIZE', (0, 1), (-1, -1), 10),
    #         ]))
        
    #         story.append(overview_table)
    #         story.append(Spacer(1, 20))
        
    #         # 2. SECURITY HEADERS
    #         story.append(Paragraph("🛡️ SECURITY HEADERS", heading_style))
            
    #         headers = self.scan_results.get('headers', {})
    #         if headers:
    #             headers_data = [['Header', 'Giá trị', 'Trạng thái']]
    #             for header, value in headers.items():
    #                 status = "✅" if value else "❌"
    #                 display_value = value[:50] + "..." if value and len(value) > 50 else value or "Thiếu"
    #                 headers_data.append([header, display_value, status])
                
    #             headers_table = Table(headers_data, colWidths=[2*inch, 3*inch, 0.8*inch])
    #             headers_table.setStyle(TableStyle([
    #                 ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2196F3')),
    #                 ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
    #                 ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
    #                 ('ALIGN', (2, 1), (2, -1), 'CENTER'),
    #                 ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
    #                 ('FONTSIZE', (0, 0), (-1, 0), 11),
    #                 ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
    #                 ('BACKGROUND', (0, 1), (-1, -1), colors.white),
    #                 ('GRID', (0, 0), (-1, -1), 1, colors.lightgrey),
    #                 ('FONTSIZE', (0, 1), (-1, -1), 9),
    #                 ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f9f9f9')]),
    #             ]))
    #             story.append(headers_table)
    #         else:
    #             story.append(Paragraph("Không có thông tin headers", normal_style))
            
    #         story.append(Spacer(1, 20))
        
    #     # 3. CẢNH BÁO BẢO MẬT
    #         story.append(Paragraph("⚠️ CẢNH BÁO BẢO MẬT", heading_style))
            
    #         warnings = self.scan_results.get('warnings', [])
    #         if warnings:
    #             for i, warning in enumerate(warnings):
    #                 # Xác định màu dựa trên loại cảnh báo
    #                 if '❌' in warning:
    #                     color = colors.red
    #                 elif '⚠️' in warning:
    #                     color = colors.orange
    #                 else:
    #                     color = colors.black
                    
    #                 warning_text = f"• {warning}"
    #                 warning_para = Paragraph(warning_text, ParagraphStyle(
    #                     'Warning',
    #                     parent=normal_style,
    #                     textColor=color,
    #                     leftIndent=20
    #                 ))
    #                 story.append(warning_para)
    #         else:
    #             story.append(Paragraph("🔐 Không phát hiện rủi ro nghiêm trọng.", normal_style))
        
    #         story.append(Spacer(1, 20))
        
    #         # 4. ĐỀ XUẤT CẢI THIỆN
    #         story.append(Paragraph("💡 ĐỀ XUẤT CẢI THIỆN", heading_style))
            
    #         recommendations = self.scan_results.get('recommendations', [])
    #         if recommendations:
    #             for rec in recommendations:
    #                 rec_para = Paragraph(f"• {rec}", ParagraphStyle(
    #                     'Recommendation',
    #                     parent=normal_style,
    #                     textColor=colors.HexColor('#4CAF50'),
    #                     leftIndent=20
    #                 ))
    #                 story.append(rec_para)
    #         else:
    #             story.append(Paragraph("🎉 Website của bạn có bảo mật tốt! Tiếp tục duy trì và cập nhật thường xuyên.", normal_style))
        
    #         story.append(Spacer(1, 20))
        
    #         # 5. THÔNG TIN THÊM
    #         story.append(Paragraph("📄 THÔNG TIN THÊM", heading_style))
        
    #         # Server info
    #         server = self.scan_results.get('server', 'Không xác định')
    #         story.append(Paragraph(f"<b>Server:</b> {server}", normal_style))
        
    #         # Directory listing
    #         dirs = self.scan_results.get('directory_listing', [])
    #         if dirs:
    #             story.append(Paragraph(f"<b>Directory Listing:</b> Phát hiện {len(dirs)} thư mục", normal_style))
    #         else:
    #             story.append(Paragraph("<b>Directory Listing:</b> Không phát hiện", normal_style))
        
    #         # Footer
    #         story.append(Spacer(1, 30))
    #         footer = Paragraph(
    #             f"Báo cáo được tạo bởi Security Scanner Pro • Trang 1/1 • {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}",
    #             ParagraphStyle(
    #                 'Footer',
    #                 parent=normal_style,
    #                 fontSize=8,
    #                 textColor=colors.grey,
    #                 alignment=TA_CENTER
    #             )
    #         )
    #         story.append(footer)
            
    #         # Build PDF
    #         doc.build(story)
        
    #     except ImportError:
    #         QMessageBox.critical(self, "Lỗi", 
    #             "Thư viện ReportLab chưa được cài đặt!\n"
    #             "Vui lòng cài đặt bằng lệnh: pip install reportlab")
    #         raise
    #     except Exception as e:
    #         raise e
    def export_pdf_report(self, file_path):
        """Xuất báo cáo PDF với hỗ trợ Unicode"""
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import inch
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_CENTER, TA_LEFT
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont  # QUAN TRỌNG: Thêm dòng này
            import datetime
        
        # ===== 1. ĐĂNG KÝ FONT TIẾNG VIỆT =====
            try:
                # Thử các font phổ biến trên Windows
                font_paths = [
                    "C:/Windows/Fonts/arial.ttf",          # Arial
                    "C:/Windows/Fonts/tahoma.ttf",         # Tahoma
                    "C:/Windows/Fonts/times.ttf",          # Times New Roman
                    "C:/Windows/Fonts/segoeui.ttf",        # Segoe UI
                    "C:/Windows/Fonts/verdana.ttf",        # Verdana
                ]
            
                registered_font = False
                for font_path in font_paths:
                    if os.path.exists(font_path):
                        font_name = os.path.basename(font_path).split('.')[0]
                        pdfmetrics.registerFont(TTFont(font_name, font_path))
                        registered_font = True
                        print(f"Đã đăng ký font: {font_name}")
                        break
            
                if not registered_font:
                    # Fallback: Dùng font mặc định
                    from reportlab.rl_config import canvas_basefontname as _baseFontName
                    font_name = _baseFontName
            except:
                font_name = "Helvetica"  # Fallback
        
            # ===== 2. TẠO DOCUMENT =====
            doc = SimpleDocTemplate(file_path, pagesize=A4)
            story = []
        
            # ===== 3. ĐỊNH NGHĨA STYLES VỚI FONT TIẾNG VIỆT =====
            styles = getSampleStyleSheet()
        
            # Title style
            title_style = ParagraphStyle(
                'CustomTitle',
                parent=styles['Heading1'],
                fontName=font_name,  # QUAN TRỌNG: Thêm fontName
                fontSize=22,
                textColor=colors.HexColor('#4CAF50'),
                spaceAfter=25,
                alignment=TA_CENTER
            )
        
            # Heading style
            heading_style = ParagraphStyle(
                'CustomHeading',
                parent=styles['Heading2'],
                fontName=font_name,
                fontSize=14,
                textColor=colors.HexColor('#2196F3'),
                spaceAfter=10,
                spaceBefore=15
            )
        
            # Normal style
            normal_style = ParagraphStyle(
                'CustomNormal',
                parent=styles['Normal'],
                fontName=font_name,
                fontSize=10,
                textColor=colors.black,
                spaceAfter=5
            )
        
            # ===== 4. TIÊU ĐỀ =====
            title = Paragraph("<b>BÁO CÁO BẢO MẬT WEBSITE</b>", title_style)
            story.append(title)
        
            # ===== 5. THÔNG TIN CƠ BẢN =====
            story.append(Paragraph(f"<b>Thời gian:</b> {time.strftime('%H:%M:%S %d/%m/%Y')}", normal_style))
            story.append(Paragraph(f"<b>URL:</b> {self.scan_results.get('url', 'N/A')}", normal_style))
            story.append(Spacer(1, 15))
        
            # ===== 6. TỔNG QUAN =====
            story.append(Paragraph("<b>TỔNG QUAN</b>", heading_style))
        
            # Tính điểm và trạng thái
            score = self.scan_results.get('score', 0)
            score_status = self.get_score_status(score)
        
            # Xử lý emoji để hiển thị đúng
            def clean_text(text):
                """Thay thế emoji bằng text để tránh lỗi font"""
                replacements = {
                    '✅': '[OK]',
                    '❌': '[FAIL]',
                    '⚠️': '[WARN]',
                    '🟢': '[GREEN]',
                    '🟡': '[YELLOW]',
                    '🟠': '[ORANGE]',
                    '🔴': '[RED]',
                    '⚫': '[BLACK]',
                    '🔄': '[REDIRECT]',
                    '🔥': '[FIRE]',
                    '❓': '[UNKNOWN]',
                    '🔐': '[LOCK]',
                    '🎉': '[CELEBRATE]',
                    '💡': '[IDEA]',
                    '📊': '[CHART]',
                    '🛡️': '[SHIELD]',
                    '📄': '[DOC]',
                    '📁': '[FOLDER]',
                    '📏': '[RULER]'
                }
                for emoji, replacement in replacements.items():
                    text = text.replace(emoji, replacement)
                return text
            
            # Tạo table tổng quan
            overview_data = [
                ['Thông số', 'Giá trị', 'Trạng thái'],
                ['Điểm bảo mật', f"{score}/100", clean_text(score_status)],
                ['HTTPS', 'Có' if self.scan_results.get('https') else 'Không', 
                '[OK]' if self.scan_results.get('https') else '[FAIL]'],
                ['HTTP Code', str(self.scan_results.get('http_code', '---')), 
                clean_text(self.get_http_status(self.scan_results.get('http_code', 0)))],
                ['Thời gian phản hồi', f"{self.scan_results.get('response_time', 0)}ms", 
                '[OK] Tốt' if self.scan_results.get('response_time', 1000) < 1000 else '[WARN] Chậm'],
                ['Trạng thái', 'ONLINE' if self.scan_results.get('online') else 'OFFLINE', 
                '[OK]' if self.scan_results.get('online') else '[FAIL]']
            ]
        
            overview_table = Table(overview_data, colWidths=[2*inch, 2*inch, 1.5*inch])
            overview_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#4CAF50')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), font_name + '-Bold' if hasattr(pdfmetrics, 'getRegisteredFontNames') and f'{font_name}-Bold' in pdfmetrics.getRegisteredFontNames() else font_name),
                ('FONTSIZE', (0, 0), (-1, 0), 11),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                ('GRID', (0, 0), (-1, -1), 1, colors.grey),
                ('FONTSIZE', (0, 1), (-1, -1), 9),
                ('FONTNAME', (0, 1), (-1, -1), font_name),
            ]))
        
            story.append(overview_table)
            story.append(Spacer(1, 15))
        
            # ===== 7. SECURITY HEADERS =====
            story.append(Paragraph("<b>SECURITY HEADERS</b>", heading_style))
        
            headers = self.scan_results.get('headers', {})
            if headers:
                headers_data = [['Header', 'Giá trị', 'Trạng thái']]
                important_headers = ["Strict-Transport-Security", "X-Frame-Options", 
                                "X-Content-Type-Options", "Content-Security-Policy"]
                
                for header in important_headers:
                    value = headers.get(header)
                    has_header = bool(value)
                    display_value = value[:50] + "..." if value and len(value) > 50 else (value or "Thiếu")
                    status = "[OK]" if has_header else "[FAIL]"
                    headers_data.append([header, display_value, status])
                
                headers_table = Table(headers_data, colWidths=[2.5*inch, 2.5*inch, 0.8*inch])
                headers_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2196F3')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('ALIGN', (2, 1), (2, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), font_name + '-Bold' if hasattr(pdfmetrics, 'getRegisteredFontNames') and f'{font_name}-Bold' in pdfmetrics.getRegisteredFontNames() else font_name),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                    ('GRID', (0, 0), (-1, -1), 1, colors.lightgrey),
                    ('FONTSIZE', (0, 1), (-1, -1), 9),
                    ('FONTNAME', (0, 1), (-1, -1), font_name),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f9f9f9')]),
                ]))
                story.append(headers_table)
            else:
                story.append(Paragraph("Không có thông tin headers", normal_style))
            
            story.append(Spacer(1, 15))
            
            # ===== 8. CẢNH BÁO BẢO MẬT =====
            story.append(Paragraph("<b>CẢNH BÁO BẢO MẬT</b>", heading_style))
            
            warnings = self.scan_results.get('warnings', [])
            if warnings:
                for i, warning in enumerate(warnings):
                    warning_clean = clean_text(warning)
                    warning_text = f"• {warning_clean}"
                    
                    # Xác định màu
                    if '[FAIL]' in warning_clean:
                        text_color = colors.red
                    elif '[WARN]' in warning_clean:
                        text_color = colors.orange
                    else:
                        text_color = colors.black
                    
                    warning_para = Paragraph(warning_text, ParagraphStyle(
                        'Warning',
                        parent=normal_style,
                        fontName=font_name,
                        textColor=text_color,
                        leftIndent=15
                    ))
                    story.append(warning_para)
            else:
                story.append(Paragraph("[LOCK] Không phát hiện rủi ro nghiêm trọng.", normal_style))
            
            story.append(Spacer(1, 15))
            
            # ===== 9. ĐỀ XUẤT CẢI THIỆN =====
            story.append(Paragraph("<b>ĐỀ XUẤT CẢI THIỆN</b>", heading_style))
            
            recommendations = self.scan_results.get('recommendations', [])
            if recommendations:
                for rec in recommendations:
                    rec_clean = clean_text(rec)
                    rec_para = Paragraph(f"• {rec_clean}", ParagraphStyle(
                        'Recommendation',
                        parent=normal_style,
                        fontName=font_name,
                        textColor=colors.HexColor('#4CAF50'),
                        leftIndent=15
                    ))
                    story.append(rec_para)
            else:
                story.append(Paragraph("[CELEBRATE] Website của bạn có bảo mật tốt! Tiếp tục duy trì và cập nhật thường xuyên.", normal_style))
            
            story.append(Spacer(1, 15))
        
            # ===== 10. THÔNG TIN THÊM =====
            story.append(Paragraph("<b>THÔNG TIN THÊM</b>", heading_style))
            
            # Server info
            server = self.scan_results.get('server', 'Không xác định')
            story.append(Paragraph(f"<b>Server:</b> {server}", normal_style))
            
            # Directory listing
            dirs = self.scan_results.get('directory_listing', [])
            if dirs:
                story.append(Paragraph(f"<b>Directory Listing:</b> Phát hiện {len(dirs)} thư mục", normal_style))
            else:
                story.append(Paragraph("<b>Directory Listing:</b> Không phát hiện", normal_style))
            
            # ===== 11. FOOTER =====
            story.append(Spacer(1, 25))
            footer_text = f"Báo cáo được tạo bởi Security Scanner Pro • Trang 1/1 • {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}"
            footer = Paragraph(
                footer_text,
                ParagraphStyle(
                    'Footer',
                    parent=normal_style,
                    fontName=font_name,
                    fontSize=8,
                    textColor=colors.grey,
                    alignment=TA_CENTER
                )
            )
            story.append(footer)
            
            # ===== 12. BUILD PDF =====
            doc.build(story)
            
        except ImportError as e:
            QMessageBox.critical(self, "Lỗi", 
                f"Thư viện ReportLab chưa được cài đặt hoặc lỗi font!\n"
                f"Chi tiết: {str(e)}\n"
                "Vui lòng cài đặt bằng lệnh: pip install reportlab")
            raise
        except Exception as e:
            QMessageBox.critical(self, "Lỗi PDF", f"Lỗi khi tạo PDF: {str(e)}")
            raise
    def get_score_status(self, score):
        """Xác định trạng thái dựa trên điểm"""
        if score >= 90:
            return "🟢 RẤT TỐT"
        elif score >= 70:
            return "🟡 KHÁ"
        elif score >= 50:
            return "🟠 TRUNG BÌNH"
        elif score >= 30:
            return "🔴 YẾU"
        else:
            return "⚫ RẤT YẾU"

    def get_http_status(self, code):
        """Xác định trạng thái HTTP code"""
        if 200 <= code < 300:
            return "✅ Thành công"
        elif 300 <= code < 400:
            return "🔄 Chuyển hướng"
        elif 400 <= code < 500:
            return "❌ Lỗi client"
        elif 500 <= code < 600:
            return "🔥 Lỗi server"
        else:
            return "❓ Không xác định"
        
    def show_about(self):
        QMessageBox.about(self, "Giới thiệu",
            "<h2>Website Security Scanner Pro</h2>"
            "<p>Phiên bản: 1.0.0</p>"
            "<p>Công cụ quét bảo mật website chuyên nghiệp</p>"
            "<p>Phát triển với PyQt5</p>"
            "<p>© 2024 - Website Security Scanner</p>")

def main():
    app = QApplication(sys.argv)
    
    # Set application style
    app.setStyle('Fusion')
    
    # Create and show window
    scanner = WebsiteScannerApp()
    scanner.show()
    
    sys.exit(app.exec_())

if __name__ == '__main__':
    main()