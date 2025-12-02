# scanner_app.py - PYQT5 VERSION WITH FULL INTEGRATION
import os
os.environ['QT_QPA_FONTDIR'] = 'C:/Windows/Fonts'  # Đường dẫn đến thư mục font
import sys
import time
from PyQt5.QtWidgets import *
from PyQt5.QtCore import *
from PyQt5.QtGui import *
import requests
# Import từ các module của bạn
from Status_checker.status import check_status
from Security.security import check_https, check_headers, check_directory_listing, check_server_version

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
        self.setStyleSheet(self.get_stylesheet())
        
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
        input_panel = self.create_input_panel()
        main_layout.addWidget(input_panel)
        
        # ===== PROGRESS BAR =====
        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setVisible(False)
        main_layout.addWidget(self.progress_bar)
        
        # ===== TAB WIDGET =====
        self.tab_widget = QTabWidget()
        self.tab_widget.setObjectName("tabWidget")
        self.tab_widget.setStyleSheet("""
            QTabBar::tab {
                padding: 6px 12px;
                margin-right: 2px;
                font-size: 11px;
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
            QStatusBar {header
                font-size: 10px;  /* Chữ nhỏ hơn */
                font-weight: 400;
            }
        """)
        
        # ===== MENU BAR =====
        self.setup_menu()
    
    def create_input_panel(self):
        panel = QWidget()
        layout = QHBoxLayout(panel)
        layout.setContentsMargins(15, 8, 15, 8)
        
        # URL Label
        url_label = QLabel("URL:")
        url_label.setObjectName("inputLabel")
        
        # URL Input
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("https://example.com hoặc example.com")
        self.url_input.setObjectName("urlInput")
        self.url_input.setMinimumHeight(32)
        self.url_input.returnPressed.connect(self.start_scan)
        
        # Scan Button
        self.scan_btn = QPushButton("🚀 Quét")
        self.scan_btn.setObjectName("primaryButton")
        self.scan_btn.setFixedWidth(85)  # Tăng lên 85px để cân đối
        self.scan_btn.setMinimumHeight(32)
        self.scan_btn.clicked.connect(self.start_scan)

        # Clear Button
        self.clear_btn = QPushButton("🗑️ Xóa")
        self.clear_btn.setObjectName("secondaryButton")
        self.clear_btn.setFixedWidth(85)  # Đặt cùng kích thước 85px
        self.clear_btn.setMinimumHeight(32)
        self.clear_btn.clicked.connect(self.clear_results)
        
        layout.addWidget(url_label)
        layout.addWidget(self.url_input, stretch=1)
        layout.addWidget(self.scan_btn)
        layout.addWidget(self.clear_btn)
        
        return panel
    
    def create_overview_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # ===== METRICS GRID =====
        metrics_grid = QGridLayout()
        metrics_grid.setSpacing(8)
        
        # Card 1: Security Score
        self.score_card = self.create_metric_card("ĐIỂM BẢO MẬT", "0", "#4CAF50")
        metrics_grid.addWidget(self.score_card, 0, 0)
        
        # Card 2: HTTPS Status
        self.https_card = self.create_metric_card("HTTPS", "❓", "#FF9800")
        metrics_grid.addWidget(self.https_card, 0, 1)
        
        # Card 3: Response Time
        self.time_card = self.create_metric_card("THỜI GIAN", "0ms", "#2196F3")
        metrics_grid.addWidget(self.time_card, 0, 2)
        
        # Card 4: HTTP Code
        self.code_card = self.create_metric_card("HTTP CODE", "---", "#9C27B0")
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
                color: #e3f2fd !important;  /* Màu xanh sáng */
                font-size: 12px;
                font-weight: 500;
                background: transparent;
            }
        """
        self.url_label.setStyleSheet(label_style)
        self.online_label.setStyleSheet(label_style)
        self.status_explanation.setStyleSheet(label_style)

        self.url_label.setStyleSheet("color: #80d8ff; font-size: 12px; font-weight: 500;")
        self.online_label.setStyleSheet("color: #69f0ae; font-size: 12px; font-weight: 500;")
        self.status_explanation.setStyleSheet("color: #ffea00; font-size: 11px; font-weight: 500;")
        
        for i in range(status_layout.rowCount()):
            item = status_layout.itemAt(i, QFormLayout.LabelRole)
            if item and item.widget():
                item.widget().setStyleSheet("color: #4fc3f7; font-weight: 600; font-size: 12px;")
    
        status_group.setLayout(status_layout)
        layout.addWidget(status_group)
        status_layout.addRow("URL:", self.url_label)
        status_layout.addRow("Online:", self.online_label)
        status_layout.addRow("Giải thích:", self.status_explanation)
        
        status_layout.addRow("URL:", self.url_label)
        status_layout.addRow("Online:", self.online_label)
        status_layout.addRow("Giải thích:", self.status_explanation)
        
        status_group.setLayout(status_layout)
        layout.addWidget(status_group)
        layout.addSpacing(20)
        
        # ===== SECURITY CHECKS =====
        checks_group = QGroupBox("✅ KIỂM TRA BẢO MẬT")
        checks_group.setMaximumHeight(150)
        checks_layout = QGridLayout()
        checks_layout.setVerticalSpacing(8)
        checks_layout.setHorizontalSpacing(15)
        
        self.checks = {
            "https": QCheckBox("HTTPS"),
            "hsts": QCheckBox("HSTS"),
            "xframe": QCheckBox("X-Frame"),
            "xcontent": QCheckBox("X-Content"),
            "csp": QCheckBox("CSP"),
            "directory": QCheckBox("Directory"),
            "server": QCheckBox("Server ẩn")
        }
        
        row, col = 0, 0
        for check in self.checks.values():
            check.setEnabled(False)
            check.setStyleSheet("font-size: 11px;")
            checks_layout.addWidget(check, row, col)
            col += 1
            if col > 2:
                col = 0
                row += 1
        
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
        
        self.headers_table = QTableWidget()
        self.headers_table.setColumnCount(3)
        self.headers_table.setHorizontalHeaderLabels(["Header", "Giá trị", "Trạng thái"])
        self.headers_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.headers_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.headers_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.headers_table.verticalHeader().setDefaultSectionSize(30)  # Giảm chiều cao dòng
        self.headers_table.setMaximumHeight(200)  # Giới hạn chiều cao
        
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
        
        self.score_progress = QProgressBar()
        self.score_progress.setRange(0, 100)
        self.score_progress.setTextVisible(True)
        self.score_progress.setFixedHeight(22)
        self.score_progress.setStyleSheet("""
            QProgressBar {
                height: 22px;
                text-align: center;
                font-weight: 600;
                font-size: 11px;
                border: 1px solid #e2e8f0;
                border-radius: 6px;
                background-color: white;
                color: #4a5568;
            }
            QProgressBar::chunk {
                background: linear-gradient(90deg, #e74c3c, #f39c12, #2ecc71);
                border-radius: 5px;
            }
        """)
        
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
    
    # def create_metric_card(self, title, value, color):
    #     card = QFrame()
    #     card.setObjectName("metricCard")
    #     card.setFixedHeight(75)
    #     color_map = {
    #         "#4CAF50": "#2ecc71",  # Xanh lá
    #         "#FF9800": "#f39c12",  # Cam
    #         "#2196F3": "#3498db",  # Xanh dương
    #         "#9C27B0": "#9b59b6"   # Tím
    #     }
        
    #     card_color = color_map.get(color, color)
    #     card.setStyleSheet(f"""
    #          #metricCard {{
    #             background: linear-gradient(135deg, #ffffff, #f8f9fa);
    #             border-radius: 8px;
    #             border: 1px solid {card_color}40;
    #             border-top: 3px solid {card_color};
    #             padding: 8px;
    #             margin: 2px;
    #         }}
    #     """)
        
    #     layout = QVBoxLayout(card)
    #     layout.setContentsMargins(8, 8, 8, 8)
    #     layout.setSpacing(4)
        
    #     title_label = QLabel(title)
    #     title_label.setStyleSheet(f"""
    #         font-weight: bold;
    #         font-size: 9px;
    #         color: #4a5568;
    #         background: transparent;
    #         text-transform: uppercase;
    #         letter-spacing: 0.5px;
    #     """)
    #     title_label.setAlignment(Qt.AlignCenter)
        
    #     value_label = QLabel(value)
    #     value_label.setStyleSheet("""
    #         font-size: 14px;
    #         font-weight: bold;
    #         color: {card_color};
    #         background: transparent;
    #     """)
    #     value_label.setAlignment(Qt.AlignCenter)
        
    #     layout.addWidget(title_label)
    #     layout.addWidget(value_label)
        
    #     # Store reference
    #     setattr(self, f"{title.lower().replace(' ', '_').replace('đ', 'd').replace('ê', 'e')}_value", value_label)
        
    #     return card
    def create_metric_card(self, title, value, color):
        card = QFrame()
        card.setObjectName("securityMetricCard")
        card.setFixedHeight(70)
    
        # Security color mapping
        security_colors = {
            "#4CAF50": "#00e676",  # Xanh bảo mật
            "#FF9800": "#ff9100",  # Cam cảnh báo
            "#2196F3": "#2979ff",  # Xanh dương thông tin
            "#9C27B0": "#aa00ff"   # Tím mã hóa
        }
    
        card_color = security_colors.get(color, color)
    
        card.setStyleSheet(f"""
        #securityMetricCard {{
            background: qradialgradient(
                cx:0.5, cy:0.5, radius: 1,
                fx:0.5, fy:0.5,
                stop:0 {card_color}20,
                stop:1 rgba(13, 27, 49, 0.9)
            );
            border: 1px solid {card_color}40;
            border-top: 2px solid {card_color};
            border-radius: 8px;
            padding: 6px;
            margin: 2px;
            }}
        QLabel#title {{
            font-size: 8px;
            font-weight: 700;
            color: #bbdefb;
            background: transparent;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 1px;
            }}
        QLabel#value {{
            font-size: 14px;
            font-weight: 800;
            color: {card_color};
            background: transparent;
            text-shadow: 0px 0px 6px {card_color}40;
            margin-top: 1px;
        }}
    """)
    
        layout = QVBoxLayout(card)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(1)
    
        # Title with security icon
        icon_map = {
            "ĐIỂM BẢO MẬT": "🛡️",
            "HTTPS": "🔒",
            "THỜI GIAN": "⏱️",
            "HTTP CODE": "📡"
        }
    
        icon = icon_map.get(title, "📊")
        title_label = QLabel(f"{icon} {title}")
        title_label.setObjectName("title")
        title_label.setAlignment(Qt.AlignCenter)
        title_label.setWordWrap(True)
        title_label.setMaximumHeight(16)
    
        value_label = QLabel(value)
        value_label.setObjectName("value")
        value_label.setAlignment(Qt.AlignCenter)
    
        layout.addWidget(title_label)
        layout.addWidget(value_label)
    
        # Store reference
        attr_name = title.lower().replace(' ', '_').replace('đ', 'd').replace('ê', 'e')
        setattr(self, f"{attr_name}_value", value_label)
    
        return card
    def setup_menu(self):
        menubar = self.menuBar()
        menubar.setNativeMenuBar(False)  # Cho hiển thị đẹp trên Windows
        menubar.setStyleSheet("""
            QMenuBar {
                background-color: #2d2d2d;
                color: white;
                font-size: 11px;
            }
            QMenuBar::item:selected {
                background-color: #4CAF50;
            }
        """)
        
        # File menu
        file_menu = menubar.addMenu("📁 Tệp")
        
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
        help_menu = menubar.addMenu("❓ Trợ giúp")
        
        about_action = QAction("Giới thiệu", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)
    
    # ===== CORE SCANNING LOGIC =====
    
    def start_scan(self):
        url = self.url_input.text().strip()
        if not url:
            QMessageBox.warning(self, "⚠️ Cảnh báo", "Vui lòng nhập URL để quét!")
            return
    
        # Disable UI during scan
        self.set_ui_enabled(False)
    
        # Animated progress bar for security scan
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 0)  # Indeterminate
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                border: 2px solid #1e3a5f;
                border-radius: 8px;
                background-color: #0a1429;
                text-align: center;
                color: #00e5ff;
                font-weight: bold;
                font-size: 12px;
                height: 26px;
            }
            QProgressBar::chunk {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #ff1744, stop:0.5 #ffea00, stop:1 #00e676);
                border-radius: 6px;
                animation: scan 1.5s infinite;
            }
        """)
    
        self.status_bar.showMessage(f"🔍 Đang quét bảo mật: {url}...")
    
        # Security scan animation
        self.scan_animation = QPropertyAnimation(self.scan_btn, b"geometry")
        self.scan_animation.setDuration(500)
        self.scan_animation.setStartValue(self.scan_btn.geometry())
        self.scan_animation.setKeyValueAt(0.5, QRect(
        self.scan_btn.x() - 3, 
        self.scan_btn.y() - 3,
        self.scan_btn.width() + 6, 
        self.scan_btn.height() + 6
        ))
        self.scan_animation.setEndValue(self.scan_btn.geometry())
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
        # Cập nhật metrics
        self.diểm_bảo_mật_value.setText(f"{results.get('score', 0)}")
        
        https_text = "✅" if results.get('https') else "❌"
        self.https_value.setText(https_text)
        
        response_time = results.get('response_time', 0)
        if isinstance(response_time, float):
            response_time = int(response_time)
        self.thời_gian_value.setText(f"{response_time}ms")
        self.http_code_value.setText(str(results.get('http_code', '---')))
        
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
        for key, check_widget in self.checks.items():
            check_widget.setChecked(checks.get(key, False))
            check_widget.setEnabled(True)
    
    def update_security_tab(self, results):
        """Cập nhật tab bảo mật"""
        # Cập nhật headers table
        headers = results.get('headers', {})
        self.headers_table.setRowCount(len(headers))
        
        for i, (header, value) in enumerate(headers.items()):
            # Header name
            self.headers_table.setItem(i, 0, QTableWidgetItem(header))
            
            # Value (truncate if too long)
            display_value = value[:100] + "..." if value and len(value) > 100 else value or "Thiếu"
            self.headers_table.setItem(i, 1, QTableWidgetItem(display_value))
            
            # Status with icon
            status_item = QTableWidgetItem()
            status_item.setTextAlignment(Qt.AlignCenter)
            
            if value:
                status_item.setText("✅")
                status_item.setForeground(QColor("#4CAF50"))
            else:
                status_item.setText("❌")
                status_item.setForeground(QColor("#F44336"))
                
                # Add tooltip with explanation
                explanation = self.explain_security_header(header)
                status_item.setToolTip(explanation)
            
            self.headers_table.setItem(i, 2, status_item)
        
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
        self.score_progress.setValue(int(score))
        self.score_progress.setFormat(f"{int(score)}%")
        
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
        import json
        raw_data = json.dumps(results, indent=2, ensure_ascii=False)
        self.raw_data_text.setPlainText(raw_data)
    
    # ===== HELPER FUNCTIONS (FROM MAIN.PY) =====
    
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
    
    # ===== UI UTILITIES =====
    
    def set_ui_enabled(self, enabled):
        """Bật/tắt các control UI"""
        self.scan_btn.setEnabled(enabled)
        self.clear_btn.setEnabled(enabled)
        self.url_input.setEnabled(enabled)
    
    def clear_results(self):
        """Xóa kết quả hiện tại"""
        self.scan_results = {}
        
        # Reset overview
        self.diểm_bảo_mật_value.setText("0")
        self.https_value.setText("❓")
        self.thời_gian_value.setText("0ms")
        self.http_code_value.setText("---")
        
        self.url_label.setText("Chưa có dữ liệu")
        self.online_label.setText("Chưa có dữ liệu")
        self.status_explanation.setText("Chưa có dữ liệu")
        
        for check in self.checks.values():
            check.setChecked(False)
            check.setEnabled(False)
        
        # Reset security tab
        self.headers_table.setRowCount(0)
        self.server_label.setText("Chưa có dữ liệu")
        self.server_version_label.setText("Chưa có dữ liệu")
        self.directory_listing_label.setText("Chưa có dữ liệu")
        
        # Reset comparison tab
        self.score_progress.setValue(0)
        self.score_details_label.setText("Điểm: 0/100 (0%)")
        self.benchmark_label.setText("Mức độ: Chưa có dữ liệu")
        self.comparison_list.clear()
        self.recommendations_text.clear()
        
        # Reset details tab
        self.warnings_text.clear()
        self.raw_data_text.clear()
        
        self.status_bar.showMessage("Đã xóa kết quả. Sẵn sàng quét mới.")
    
    def new_scan(self):
        """Bắt đầu quét mới"""
        self.url_input.clear()
        self.clear_results()
    
    def export_report(self):
        """Xuất báo cáo"""
        if not self.scan_results:
            QMessageBox.warning(self, "Không có dữ liệu", "Vui lòng quét website trước!")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Lưu báo cáo", "", "HTML Files (*.html);;JSON Files (*.json);;Text Files (*.txt)"
        )
        
        if file_path:
            try:
                import json
                with open(file_path, 'w', encoding='utf-8') as f:
                    if file_path.endswith('.json'):
                        json.dump(self.scan_results, f, indent=2, ensure_ascii=False)
                    elif file_path.endswith('.html'):
                        self.export_html_report(file_path)
                    else:
                        # Text format
                        f.write(f"BÁO CÁO BẢO MẬT WEBSITE\n")
                        f.write(f"Thời gian: {time.strftime('%H:%M:%S %d/%m/%Y')}\n")
                        f.write(f"URL: {self.scan_results.get('url', 'N/A')}\n")
                        f.write(f"Điểm bảo mật: {self.scan_results.get('score', 0)}/100\n")
                        f.write("\n---\n")
                
                QMessageBox.information(self, "Thành công", f"Đã xuất báo cáo thành công:\n{file_path}")
            except Exception as e:
                QMessageBox.critical(self, "Lỗi", f"Xuất báo cáo thất bại:\n{str(e)}")
    
    def export_html_report(self, file_path):
        """Xuất báo cáo HTML"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>Website Security Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; }}
                .header {{ color: #4CAF50; border-bottom: 2px solid #4CAF50; padding-bottom: 10px; }}
                .metric {{ background: #f5f5f5; padding: 15px; margin: 10px 0; border-radius: 5px; }}
                .warning {{ color: #F44336; }}
                .success {{ color: #4CAF50; }}
                table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
                th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }}
                th {{ background-color: #4CAF50; color: white; }}
            </style>
        </head>
        <body>
            <h1 class="header">🔐 BÁO CÁO BẢO MẬT WEBSITE</h1>
            <p><strong>Thời gian:</strong> {time.strftime('%H:%M:%S %d/%m/%Y')}</p>
            <p><strong>URL:</strong> {self.scan_results.get('url', 'N/A')}</p>
            
            <div class="metric">
                <h2>📊 TỔNG QUAN</h2>
                <p><strong>Điểm bảo mật:</strong> {self.scan_results.get('score', 0)}/100</p>
                <p><strong>Trạng thái:</strong> {'✅ ONLINE' if self.scan_results.get('online') else '❌ OFFLINE'}</p>
                <p><strong>HTTP Code:</strong> {self.scan_results.get('http_code', '---')}</p>
            </div>
            
            <h2>🛡️ SECURITY HEADERS</h2>
            <table>
                <tr><th>Header</th><th>Giá trị</th><th>Trạng thái</th></tr>
        """
        
        headers = self.scan_results.get('headers', {})
        for header, value in headers.items():
            status = "✅" if value else "❌"
            html += f"<tr><td>{header}</td><td>{value or 'Thiếu'}</td><td>{status}</td></tr>"
        
        html += """
            </table>
            
            <h2>⚠️ CẢNH BÁO BẢO MẬT</h2>
            <ul>
        """
        
        warnings = self.scan_results.get('warnings', [])
        for warning in warnings:
            html += f"<li>{warning}</li>"
        
        html += """
            </ul>
        </body>
        </html>
        """
        
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(html)
    
    def show_about(self):
        QMessageBox.about(self, "Giới thiệu",
            "<h2>Website Security Scanner Pro</h2>"
            "<p>Phiên bản: 1.0.0</p>"
            "<p>Công cụ quét bảo mật website chuyên nghiệp</p>"
            "<p>Phát triển với PyQt5</p>"
            "<p>© 2024 - Website Security Scanner</p>")
    
    # def get_stylesheet(self):
    #     return """
    #     QMainWindow {
    #         background-color: #f5f7fa;
    #         font-family: "Segoe UI", Arial, sans-serif;
    #         font-size: 12px;
    #     }
        
    #     QLabel#header {
    #         font-size: 20px;
    #         font-weight: 600;
    #         color: #2c3e50;
    #         padding: 12px;
    #         background: linear-gradient(90deg, #3498db, #2ecc71);
    #         -webkit-background-clip: text;
    #         -webkit-text-fill-color: transparent;
    #         border-bottom: 1px solid #e0e6ed;
    #         margin-bottom: 10px;
    #     }
        
    #     QLabel#inputLabel {
    #         font-size: 13px;
    #         font-weight: 600;
    #         color: #2c3e50;
    #         padding: 5px;
    #     }
        
    #     QLineEdit#urlInput {
    #         padding: 8px 12px;
    #         font-size: 13px;
    #         border: 1px solid #d1d9e6;
    #         border-radius: 6px;
    #         background-color: white;
    #         color: #2c3e50;
    #         selection-background-color: #3498db;
    #     }
        
    #     QLineEdit#urlInput:focus {
    #         border-color: #3498db;
    #         box-shadow: 0 0 0 2px rgba(52, 152, 219, 0.2);
    #     }
    #     QLineEdit#urlInput::placeholder {
    #         color: #a0aec0;
    #         font-style: italic;
    #     }
    #     /* Primary Button - Màu chữ sẫm hơn */
    #     QPushButton#primaryButton {
    #         background: linear-gradient(135deg, #1a5276, #154360);
    #         color: #666666;  /* Màu xanh nhạt thay vì trắng tinh */
    #         border: 1px solid #2e86c1;
    #         padding: 8px 16px;
    #         border-radius: 6px;
    #         font-weight: 600;
    #         font-size: 11px;
    #         min-height: 32px;
    #         text-shadow: 0px 1px 1px rgba(0, 0, 0, 0.5);  /* Tăng độ đổ bóng chữ */
    #     }

    #     QPushButton#primaryButton:hover {
    #         background: linear-gradient(135deg, #154360, #0e3a52);
    #         border: 1px solid #3498db;
    #         box-shadow: 0px 2px 4px rgba(52, 152, 219, 0.3);
    #         color: #ffffff;  /* Chữ sáng hơn khi hover */
    #     }

    #     QPushButton#primaryButton:pressed {
    #         background: linear-gradient(135deg, #0e3a52, #0a2c40);
    #         border: 1px solid #2980b9;
    #         box-shadow: inset 0px 1px 3px rgba(0, 0, 0, 0.5);
    #     }

    #     /* Secondary Button - Màu chữ sẫm hơn */
    #     QPushButton#secondaryButton {
    #         background: linear-gradient(135deg, #2c3e50, #34495e);
    #         color: #666666;  /* Màu xám nhạt thay vì trắng tinh */
    #         border: 1px solid #4a6572;
    #         padding: 8px 16px;
    #         border-radius: 6px;
    #         font-weight: 600;
    #         font-size: 11px;
    #         min-height: 32px;
    #         text-shadow: 0px 1px 1px rgba(0, 0, 0, 0.5);  /* Tăng độ đổ bóng chữ */
    #     }

    #     QPushButton#secondaryButton:hover {
    #         background: linear-gradient(135deg, #34495e, #2c3e50);
    #         border: 1px solid #5d7987;
    #         box-shadow: 0px 2px 4px rgba(90, 120, 140, 0.3);
    #         color: #ffffff;  /* Chữ sáng hơn khi hover */
    #     }

    #     QPushButton#secondaryButton:pressed {
    #         background: linear-gradient(135deg, #2c3e50, #243342);
    #         border: 1px solid #4a6572;
    #         box-shadow: inset 0px 1px 3px rgba(0, 0, 0, 0.5);
    #     }
    #     QTabWidget::pane {
    #         border: 1px solid #e0e6ed;
    #         background-color: white;
    #         border-radius: 8px;
    #         margin-top: 5px;
    #     }
        
    #     QTabBar::tab {
    #         background-color: #edf2f7;
    #         color: #4a5568;
    #         padding: 8px 16px;
    #         margin-right: 3px;
    #         border-top-left-radius: 6px;
    #         border-top-right-radius: 6px;
    #         font-size: 11px;
    #         font-weight: 500;
    #     }
        
    #     QTabBar::tab:selected {
    #         background-color: white;
    #         color: #3498db;
    #         border-bottom: 2px solid #3498db;
    #         font-weight: 600;
    #     }
        
    #     QTabBar::tab:hover {
    #         background-color: #e2e8f0;
    #         color: #2d3748;
    #     }
        
    #     QGroupBox {
    #         font-weight: 600;
    #         border: 1px solid #e2e8f0;
    #         border-radius: 8px;
    #         margin-top: 12px;
    #         padding-top: 15px;
    #         color: #2c3e50;
    #         background-color: white;
    #     }
        
    #     QGroupBox::title {
    #         subcontrol-origin: margin;
    #         left: 12px;
    #         padding: 0 8px 0 8px;
    #         color: #3498db;
    #     }
        
    #     QTableWidget {
    #         background-color: white;
    #         alternate-background-color: #f8f9fa;
    #         gridline-color: #e2e8f0;
    #         color: #2d3748;
    #         border: none;
    #         selection-background-color: #3498db;
    #         selection-color: white;
    #     }
        
    #     QTableWidget::item {
    #        padding: 6px;
    #        border-bottom: 1px solid #f1f5f9;
    #     }
    #     QTableWidget::item:selected {
    #         background-color: #3498db;
    #         color: white;
    #     }
    #     QHeaderView::section {
    #         background-color: #f1f5f9;
    #         color: #4a5568;
    #         padding: 8px;
    #         border: none;
    #         border-right: 1px solid #e2e8f0;
    #         font-weight: 600;
    #     }
        
    #     QTextEdit {
    #         background-color: white;
    #         color: #2d3748;
    #         border: 1px solid #e2e8f0;
    #         border-radius: 6px;
    #         padding: 8px;
    #         font-family: "Consolas", "Monaco", monospace;
    #         font-size: 11px;
    #     }
        
    #     QProgressBar {
    #         border: 1px solid #e2e8f0;
    #         border-radius: 6px;
    #         text-align: center;
    #         color: #4a5568;
    #         background-color: white;
    #         font-weight: 500;
    #     }
        
    #     QProgressBar::chunk {
    #         background: linear-gradient(90deg, #e74c3c, #f39c12, #2ecc71);
    #         border-radius: 5px;
    #     }
        
    #     QStatusBar {
    #         background-color: #f1f5f9;
    #         color: #4a5568;
    #         border-top: 1px solid #e2e8f0;
    #         font-size: 11px;
    #     }
        
    #     QListWidget {
    #         background-color: white;
    #         color: #2d3748;
    #         border: 1px solid #e2e8f0;
    #         border-radius: 6px;
    #         padding: 4px;
    #     }
    #     QListWidget::item {
    #         padding: 6px;
    #         border-radius: 4px;
    #     }
        
    #     QListWidget::item:selected {
    #         background-color: #3498db;
    #         color: white;
    #     }
        
    #     QCheckBox {
    #        color: #2d3748;
    #        padding: 4px;
    #        font-size: 11px;
    #     }
        
    #     QCheckBox::indicator {
    #         width: 18px;
    #         height: 18px;
    #         border: 1px solid #cbd5e0;
    #         border-radius: 4px;
    #         background-color: white;
    #     }
        
    #     QCheckBox::indicator:checked {
    #         background-color: #3498db;
    #         border-color: #3498db;
    #         image: url();
    #     }
        
    #     QCheckBox::indicator:unchecked:hover {
    #         border-color: #3498db;
    #     }
    #     QComboBox {
    #         border: 1px solid #d1d9e6;
    #         border-radius: 6px;
    #         padding: 6px 12px;
    #         background-color: white;
    #         color: #2d3748;
    #         min-height: 32px;
    #     }
    #     QComboBox::drop-down {
    #         border: none;
    #         width: 30px;
    #     }
    #      QComboBox::down-arrow {
    #         image: none;
    #         border-left: 5px solid transparent;
    #         border-right: 5px solid transparent;
    #         border-top: 5px solid #4a5568;
    #     }
    #     QComboBox QAbstractItemView {
    #         border: 1px solid #e2e8f0;
    #         border-radius: 6px;
    #         background-color: white;
    #         selection-background-color: #3498db;
    #         selection-color: white;
    #     }
    #     QScrollBar:vertical {
    #         border: none;
    #         background-color: #f1f5f9;
    #         width: 10px;
    #         border-radius: 5px;
    #     }
    #      QScrollBar::handle:vertical {
    #         background-color: #cbd5e0;
    #         border-radius: 5px;
    #         min-height: 30px;
    #     }
        
    #     QScrollBar::handle:vertical:hover {
    #         background-color: #a0aec0;
    #     }
    #      QScrollBar:horizontal {
    #         border: none;
    #         background-color: #f1f5f9;
    #         height: 10px;
    #         border-radius: 5px;
    #     }
        
    #     QScrollBar::handle:horizontal {
    #         background-color: #cbd5e0;
    #         border-radius: 5px;
    #         min-width: 30px;
    #     }
    #      #metricCard {
    #         background: linear-gradient(135deg, #f8f9fa, #e9ecef);
    #         border-radius: 8px;
    #         border: 1px solid #dee2e6;
    #         padding: 12px;
    #         margin: 4px;
    #     }
    #      /* Menu Bar */
    #     QMenuBar {
    #         background-color: white;
    #         color: #4a5568;
    #         border-bottom: 1px solid #e2e8f0;
    #         padding: 4px;
    #     }
        
    #     QMenuBar::item {
    #         padding: 8px 16px;
    #         border-radius: 4px;
    #     }
    #      QMenuBar::item:selected {
    #         background-color: #3498db;
    #         color: white;
    #     }
    #      QToolTip {
    #         background-color: white;
    #         color: #2d3748;
    #         border: 1px solid #e2e8f0;
    #         border-radius: 4px;
    #         padding: 8px;
    #         font-size: 11px;
    #     }
    #     """
    def get_stylesheet(self):
        return """
    /* ===== MAIN WINDOW - DARK SECURITY THEME ===== */
    QMainWindow {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
            stop:0 #0c1e3e, stop:1 #152642);
        color: #e0f2fe;
    }
    
    /* ===== HEADER WITH SECURITY ICONS ===== */
    QLabel#header {
        font-size: 22px;
        font-weight: 800;
        color: #00e5ff;
        padding: 15px;
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
            stop:0 #00e5ff, stop:0.5 #2979ff, stop:1 #00e676);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        border-bottom: 2px solid #1e3a5f;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    
    /* ===== INPUT PANEL - CYBER SECURITY STYLE ===== */
    QLabel#inputLabel {
        font-size: 13px;
        font-weight: 600;
        color: #4fc3f7;
        padding: 6px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    
    QLineEdit#urlInput {
        padding: 10px 15px;
        font-size: 13px;
        border: 2px solid #1e3a5f;
        border-radius: 8px;
        background-color: #0a1429;
        color: #80d8ff;
        font-family: 'Consolas', 'Monospace';
        selection-background-color: #1565c0;
    }
    
    QLineEdit#urlInput:focus {
        border-color: #00e5ff;
        box-shadow: 0 0 0 3px rgba(0, 229, 255, 0.2);
        background-color: #0d1b31;
    }
    
    QLineEdit#urlInput::placeholder {
        color: #546e7a;
        font-style: italic;
    }
    
    /* ===== SECURITY SCAN BUTTONS ===== */
    QPushButton#primaryButton {
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
            stop:0 #00c853, stop:1 #00e676);
        color: #ffffff;
        border: 2px solid #00e676;
        border-radius: 8px;
        padding: 6px 14px;
        font-weight: 600;
        font-size: 10px;
        text-transform: uppercase;
        letter-spacing: 0px;
        min-height: 36px;
        text-shadow: 0px 1px 2px rgba(0, 0, 0, 0.8);
    }
    
    QPushButton#primaryButton:hover {
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
            stop:0 #00e676, stop:1 #00c853);
        border: 2px solid #69f0ae;
        box-shadow: 0px 0px 15px rgba(0, 230, 118, 0.6);
    }
    
    QPushButton#primaryButton:pressed {
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
            stop:0 #00b248, stop:1 #00a844);
        border: 2px solid #00c853;
        box-shadow: inset 0px 3px 5px rgba(0, 0, 0, 0.4);
    }
    
    QPushButton#secondaryButton {
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
            stop:0 #546e7a, stop:1 #455a64);
        color: #ffffff;
        border: 2px solid #607d8b;
        border-radius: 8px;
        padding: 6px 14px;
        font-weight: 600;
        font-size: 10px;
        text-transform: uppercase;
        letter-spacing: 0px;
        min-height: 36px;
        text-shadow: 0px 1px 2px rgba(0, 0, 0, 0.8);
    }
    
    QPushButton#secondaryButton:hover {
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
            stop:0 #607d8b, stop:1 #546e7a);
        border: 2px solid #78909c;
        box-shadow: 0px 0px 10px rgba(96, 125, 139, 0.5);
    }
    
    QPushButton#secondaryButton:pressed {
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
            stop:0 #455a64, stop:1 #37474f);
        border: 2px solid #546e7a;
        box-shadow: inset 0px 3px 5px rgba(0, 0, 0, 0.4);
    }
    
    /* ===== TAB WIDGET - SECURITY DASHBOARD ===== */
    QTabWidget::pane {
        border: 2px solid #1e3a5f;
        background: rgba(13, 27, 49, 0.95);
        border-radius: 10px;
        margin-top: 5px;
    }
    
    QTabBar::tab {
        background-color: #1e3a5f;
        color: #90caf9;
        padding: 10px 20px;
        margin-right: 2px;
        border-top-left-radius: 8px;
        border-top-right-radius: 8px;
        font-size: 12px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    
    QTabBar::tab:selected {
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
            stop:0 #1565c0, stop:1 #0d47a1);
        color: white;
        border-bottom: 3px solid #00e5ff;
        font-weight: 700;
    }
    
    QTabBar::tab:hover {
        background-color: #283593;
        color: #e3f2fd;
    }
    
    /* ===== SECURITY METRIC CARDS ===== */
    #metricCard {
        background: qradialgradient(
            cx:0.5, cy:0.5, radius: 1,
            fx:0.5, fy:0.5,
            stop:0 rgba(41, 121, 255, 0.2),
            stop:1 rgba(13, 27, 49, 0.9)
        );
        border: 2px solid;
        border-top-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
            stop:0 #00e5ff, stop:1 #2979ff);
        border-left-color: rgba(41, 121, 255, 0.3);
        border-right-color: rgba(41, 121, 255, 0.3);
        border-bottom-color: rgba(41, 121, 255, 0.1);
        border-radius: 10px;
        padding: 12px;
        margin: 4px;
    }
    
    /* ===== SECURITY GROUP BOXES ===== */
    QGroupBox {
        font-weight: bold;
        font-size: 13px;
        color: #4fc3f7;
        border: 2px solid #1e3a5f;
        border-radius: 10px;
        margin-top: 15px;
        padding-top: 15px;
        background-color: rgba(21, 38, 66, 0.8);
    }
    
    QGroupBox::title {
        subcontrol-origin: margin;
        subcontrol-position: top center;
        padding: 5px 15px;
        background-color: #1a237e;
        color: #bbdefb;
        border-radius: 6px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    
    /* ===== SECURITY TABLES ===== */
    QTableWidget {
        background-color: #0a1429;
        alternate-background-color: #0d1b31;
        gridline-color: #1e3a5f;
        color: #bbdefb;
        border: 1px solid #1e3a5f;
        border-radius: 6px;
        selection-background-color: #1565c0;
        selection-color: white;
    }
    
    QTableWidget::item {
        padding: 8px;
        border-bottom: 1px solid #1e3a5f;
    }
    
    QTableWidget::item:selected {
        background-color: #1565c0;
        color: white;
    }
    
    QHeaderView::section {
        background-color: #1a237e;
        color: #bbdefb;
        padding: 10px;
        border: none;
        border-right: 1px solid #1e3a5f;
        font-weight: 600;
        text-transform: uppercase;
        font-size: 11px;
    }
    
    /* ===== SECURITY TEXT DISPLAYS ===== */
    QTextEdit, QPlainTextEdit {
        background-color: #0a1429;
        color: #80d8ff;
        border: 2px solid #1a237e;
        border-radius: 8px;
        font-family: 'Consolas', 'Monospace', 'Courier New';
        font-size: 11px;
        padding: 10px;
        selection-background-color: #1565c0;
    }
    
    /* ===== SECURITY PROGRESS BARS ===== */
    QProgressBar {
        border: 2px solid #1e3a5f;
        border-radius: 8px;
        text-align: center;
        color: white;
        background-color: #0a1429;
        font-weight: 600;
        font-size: 11px;
        height: 24px;
    }
    
    QProgressBar::chunk {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
            stop:0 #ff1744, stop:0.3 #ff9100, stop:0.7 #ffea00, stop:1 #00e676);
        border-radius: 6px;
    }
    
    /* ===== SECURITY STATUS BAR ===== */
    QStatusBar {
        background-color: #1a237e;
        color: #bbdefb;
        border-top: 2px solid #00e5ff;
        font-size: 11px;
        font-weight: 500;
        padding: 5px;
    }
    
    /* ===== SECURITY CHECKBOXES ===== */
    QCheckBox {
        color: #e3f2fd;
        font-size: 11px;
        font-weight: 500;
        spacing: 8px;
        padding: 4px;
    }
    
    QCheckBox::indicator {
        width: 18px;
        height: 18px;
        border: 2px solid #2979ff;
        border-radius: 4px;
        background: #0d1b31;
    }
    
    QCheckBox::indicator:checked {
        background-color: #00e676;
        border-color: #00e676;
        image: url('data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24"><path fill="white" d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg>');
    }
    
    QCheckBox::indicator:unchecked:hover {
        border-color: #4fc3f7;
    }
    
    /* ===== SECURITY SCROLLBARS ===== */
    QScrollBar:vertical {
        background: #1e3a5f;
        width: 14px;
        border-radius: 7px;
        border: 1px solid #0a1429;
    }
    
    QScrollBar::handle:vertical {
        background: #2979ff;
        border-radius: 7px;
        min-height: 30px;
        border: 2px solid #1e3a5f;
    }
    
    QScrollBar::handle:vertical:hover {
        background: #00b0ff;
    }
    
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
        background: none;
        border: none;
    }
    
    /* ===== MENU BAR - SECURITY THEME ===== */
    QMenuBar {
        background-color: #1a237e;
        color: #bbdefb;
        border-bottom: 2px solid #00e5ff;
        padding: 6px;
        font-size: 11px;
        font-weight: 600;
    }
    
    QMenuBar::item {
        padding: 8px 16px;
        border-radius: 4px;
        margin: 2px;
    }
    
    QMenuBar::item:selected {
        background-color: #00e5ff;
        color: #0a1429;
    }
    
    /* ===== TOOLTIPS - SECURITY STYLE ===== */
    QToolTip {
        background-color: #1a237e;
        color: #e3f2fd;
        border: 2px solid #00e5ff;
        border-radius: 6px;
        padding: 10px;
        font-size: 11px;
        font-weight: 500;
    }
    
    /* ===== LIST WIDGET - SECURITY ===== */
    QListWidget {
        background-color: #0a1429;
        color: #80d8ff;
        border: 2px solid #1e3a5f;
        border-radius: 8px;
        padding: 6px;
        font-family: 'Consolas', 'Monospace';
        font-size: 11px;
    }
    
    QListWidget::item {
        padding: 8px;
        border-radius: 4px;
        border-bottom: 1px solid #1e3a5f;
    }
    
    QListWidget::item:selected {
        background-color: #1565c0;
        color: white;
        border: 1px solid #00e5ff;
    }
    /* ===== OVERRIDE ALL LABELS FOR BETTER VISIBILITY ===== */
    QLabel {
        color: #e3f2fd !important;
        font-size: 12px !important;
        background: transparent !important;
    }

    /* Chữ đậm hơn cho tiêu đề */
    QGroupBox QLabel,
    QFormLayout QLabel {
        font-weight: 500 !important;
    }

    /* Button text riêng */
    QPushButton {
        font-size: 11px !important;
        font-weight: 600 !important;
    }
    /* ===== STATUS GROUPBOX - LIGHTEN BACKGROUND ===== */
    QGroupBox {
        background-color: rgba(30, 58, 95, 0.7) !important; /* Nền sáng hơn */
        border: 2px solid #2979ff;
        border-radius: 10px;
    }

    QGroupBox::title {
        background-color: #1565c0;  /* Màu title sáng hơn */
        color: #ffffff !important;  /* Chữ trắng */
        font-weight: 700;
    }
    """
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