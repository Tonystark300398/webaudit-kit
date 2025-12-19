from PyQt5.QtWidgets import *
from PyQt5.QtCore import *
from PyQt5.QtGui import *
class AdvancedScanPanel(QGroupBox):
    """Panel cho các tính năng quét nâng cao (phiên bản đơn giản)"""
    
    scanBasicChecks = pyqtSignal(str)  # Signal để quét basic checks
    scanXSS = pyqtSignal(str)  # Signal để quét XSS
    scanOpenRedirect = pyqtSignal(str)  # Signal để quét Open Redirect
    scanDirectoryListing = pyqtSignal(str)  # Signal để quét Directory Listing
    
    def __init__(self):
        super().__init__("QUÉT NÂNG CAO")
        self.init_ui()
        self.setup_connections()
    
    def init_ui(self):
        """Khởi tạo giao diện đơn giản"""
        self.setObjectName("advancedScanPanel")
        self.setMaximumHeight(200)
        
        # Main layout
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 15, 12, 12)
        layout.setSpacing(8)
        
        # Description
        desc_label = QLabel("Thực hiện các kiểm tra bảo mật chuyên sâu")
        desc_label.setWordWrap(True)
        desc_label.setStyleSheet("font-size: 11px; color: #94a3b8; padding: 5px;")
        layout.addWidget(desc_label)
        
        # Grid layout cho các nút
        grid_layout = QGridLayout()
        grid_layout.setSpacing(10)
        
        # 1. Quét lỗi phổ biến
        # self.common_vulns_btn = self.create_simple_button("🔄 Lỗi phổ biến", "#4CAF50")
        self.common_vulns_btn = self.create_simple_button("🔄 Lỗi phổ biến", "#2563eb")
        grid_layout.addWidget(self.common_vulns_btn, 0, 0)
        
        # 2. Lỗi XSS cơ bản
        # self.xss_btn = self.create_simple_button("🎯 XSS cơ bản", "#FF9800")
        self.xss_btn = self.create_simple_button("🎯 XSS cơ bản", "#2563eb")
        grid_layout.addWidget(self.xss_btn, 0, 1)
        
        # 3. Lỗi Open Redirect
        self.open_redirect_btn = self.create_simple_button("🔀 Open Redirect", "#2563eb")
        # self.open_redirect_btn = self.create_simple_button("🔀 Open Redirect", "#2196F3")
        grid_layout.addWidget(self.open_redirect_btn, 1, 0)
        
        # 4. Liệt kê thư mục
        self.dir_listing_btn = self.create_simple_button("📁 Directory Listing", "#2563eb")  
        # self.dir_listing_btn = self.create_simple_button("📁 Directory Listing", "#9C27B0")
        grid_layout.addWidget(self.dir_listing_btn, 1, 1)
        
        layout.addLayout(grid_layout)
        
        # Progress indicator
        self.progress_label = QLabel("Nhập URL để bắt đầu quét")
        self.progress_label.setAlignment(Qt.AlignCenter)
        self.progress_label.setStyleSheet("font-size: 10px; color: #94a3b8; margin-top: 5px;")
        layout.addWidget(self.progress_label)
        
        # Apply styles
        self.setStyleSheet(self.get_simple_styles())
    
    def create_simple_button(self, text, color):
        """Tạo nút đơn giản"""
        button = QPushButton(text)
        button.setObjectName("simpleScanBtn")
        button.setMinimumHeight(40)
        button.setCursor(Qt.PointingHandCursor)
        
        # Style đơn giản
        # button.setStyleSheet(f"""
        # QPushButton#simpleScanBtn {{
        #     background-color: rgba(255, 255, 255, 0.05);
        #     border: 1px solid #4a5568;
        #     border-radius: 6px;
        #     color: {color};
        #     font-weight: 600;
        #     font-size: 11px;
        #     padding: 8px;
        # }}
        # QPushButton#simpleScanBtn:hover {{
        #     background-color: {color}20;
        #     border: 1px solid {color};
        # }}
        # QPushButton#simpleScanBtn:disabled {{
        #     background-color: #2d3748;
        #     border: 1px solid #4a5568;
        #     color: #718096;
        # }}
        # """)
        button.setStyleSheet(f"""
        QPushButton#simpleScanBtn {{
            background-color: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 6px;
            color: #0f172a;
            font-weight: 600;
            font-size: 11px;
            padding: 8px;
            text-align: center;
        }}
        QPushButton#simpleScanBtn:hover {{
            background-color: {color};
            color: #ffffff;
            border: 1px solid {color};
        }}
        QPushButton#simpleScanBtn:disabled {{
            background-color: #f1f5f9;
            border: 1px solid #cbd5e1;
            color: #94a3b8;
        }}
        """)
        
        return button
    
    def setup_connections(self):
        """Thiết lập kết nối signal/slot"""
        self.common_vulns_btn.clicked.connect(lambda: self.emit_scan_signal("common_vulns"))
        self.xss_btn.clicked.connect(lambda: self.emit_scan_signal("xss"))
        self.open_redirect_btn.clicked.connect(lambda: self.emit_scan_signal("open_redirect"))
        self.dir_listing_btn.clicked.connect(lambda: self.emit_scan_signal("directory"))
    
    def emit_scan_signal(self, scan_type):
        """Phát signal dựa trên loại quét"""
        if hasattr(self, 'current_url') and self.current_url:
            if scan_type == "common_vulns":
                self.scanBasicChecks.emit(self.current_url)
            elif scan_type == "xss":
                self.scanXSS.emit(self.current_url)
            elif scan_type == "open_redirect":
                self.scanOpenRedirect.emit(self.current_url)
            elif scan_type == "directory":
                self.scanDirectoryListing.emit(self.current_url)
    
    def set_current_url(self, url):
        """Thiết lập URL hiện tại cho các nút quét"""
        self.current_url = url
        enabled = bool(url and url.strip())
        
        # Bật/tắt các nút dựa trên URL
        self.common_vulns_btn.setEnabled(enabled)
        self.xss_btn.setEnabled(enabled)
        self.open_redirect_btn.setEnabled(enabled)
        self.dir_listing_btn.setEnabled(enabled)
        
        if enabled:
            self.progress_label.setText(f"URL: {url[:40]}...")
    
    def set_scan_progress(self, scan_type, in_progress):
        """Cập nhật trạng thái quét"""
        buttons = {
            "common_vulns": self.common_vulns_btn,
            "xss": self.xss_btn,
            "open_redirect": self.open_redirect_btn,
            "directory": self.dir_listing_btn
        }
        
        if scan_type in buttons:
            button = buttons[scan_type]
            if in_progress:
                button.setEnabled(False)
                button.setText(f"⏳ Đang quét...")
                self.progress_label.setText(f"Đang quét {scan_type}...")
            else:
                button.setEnabled(True)
                # Reset text về ban đầu
                text_map = {
                    "common_vulns": "🔄 Lỗi phổ biến",
                    "xss": "🎯 XSS cơ bản",
                    "open_redirect": "🔀 Open Redirect",
                    "directory": "📁 Directory Listing"
                }
                button.setText(text_map.get(scan_type, "Quét"))
                self.progress_label.setText(f"Hoàn thành {scan_type}")
    
    def update_scan_results(self, scan_type, results):
        """Cập nhật kết quả quét"""
        buttons = {
            "common_vulns": self.common_vulns_btn,
            "xss": self.xss_btn,
            "open_redirect": self.open_redirect_btn,
            "directory": self.dir_listing_btn
        }
        
        if scan_type in buttons:
            button = buttons[scan_type]
            
            # Đếm số lỗi
            if scan_type == "common_vulns":
                error_count = len(results.get('common_vulns', []))
            elif scan_type == "xss":
                error_count = len(results.get('xss_vulnerabilities', []))
            elif scan_type == "open_redirect":
                error_count = len(results.get('open_redirects', []))
            elif scan_type == "directory":
                error_count = len(results.get('directory_listing', []))
            else:
                error_count = 0
            
            # Hiển thị số lỗi trên nút
            if error_count > 0:
                # Thêm badge số lỗi
                text_map = {
                    "common_vulns": "🔄 Lỗi phổ biến",
                    "xss": "🎯 XSS cơ bản",
                    "open_redirect": "🔀 Open Redirect",
                    "directory": "📁 Directory Listing"
                }
                base_text = text_map.get(scan_type, "Quét")
                button.setText(f"{base_text} ({error_count})")
    
    def clear_results(self):
        """Xóa tất cả kết quả và reset panel"""
        self.progress_label.setText("Nhập URL để bắt đầu quét")
        self.current_url = None
        
        # Reset tất cả buttons
        buttons = [
            self.common_vulns_btn,
            self.xss_btn,
            self.open_redirect_btn,
            self.dir_listing_btn
        ]
        
        for button in buttons:
            button.setEnabled(False)
        
        # Reset text
        self.common_vulns_btn.setText("🔄 Lỗi phổ biến")
        self.xss_btn.setText("🎯 XSS cơ bản")
        self.open_redirect_btn.setText("🔀 Open Redirect")
        self.dir_listing_btn.setText("📁 Directory Listing")
    
    # def get_simple_styles(self):
    #     """Lấy stylesheet đơn giản"""
    #     return """
    #     /* AdvancedScanPanel - Simple Version */
    #     #advancedScanPanel {
    #         background: rgba(13, 27, 49, 0.95);
    #         border: 2px solid #1e3a5f;
    #         border-radius: 10px;
    #         color: #e2e8f0;
    #         font-weight: 600;
    #         margin-top: 5px;
    #     }
        
    #     #advancedScanPanel::title {
    #         subcontrol-origin: margin;
    #         subcontrol-position: top center;
    #         padding: 0px 10px;
    #         background-color: #1e3a5f;
    #         color: #00e5ff;
    #         border-top-left-radius: 8px;
    #         border-top-right-radius: 8px;
    #         font-size: 13px;
    #         font-weight: bold;
    #     }
    #     """
    # def get_simple_styles(self):
    #     """Lấy stylesheet đơn giản"""
    #     return """
    #     /* AdvancedScanPanel - Professional Version */
    #     #advancedScanPanel {
    #         background: #f8fafc;
    #         border: 1px solid #e2e8f0;
    #         border-radius: 8px;
    #         color: #0f172a;
    #         font-weight: 600;
    #         margin-top: 5px;
    #         padding-top: 30px;
    #     }
        
    #     #advancedScanPanel::title {
    #         subcontrol-origin: margin;
    #         subcontrol-position: top center;
    #         padding: 0px 10px;
    #         background-color: #2563eb;
    #         color: #ffffff;
    #         border-top-left-radius: 6px;
    #         border-top-right-radius: 6px;
    #         font-size: 12px;
    #         font-weight: bold;
    #         margin-top: -8px;
    #     }
    #     """
    def get_simple_styles(self):
        """Lấy stylesheet đơn giản"""
        return """
        /* AdvancedScanPanel - Simple Version */
        #advancedScanPanel {
            background: #f8fafc;
            border: 2px solid #e2e8f0;
            border-radius: 10px;
            color: #0f172a;
            font-weight: 600;
            margin-top: 10px;
        }
        
        #advancedScanPanel::title {
            subcontrol-origin: padding;
            subcontrol-position: top left;
            left: 10px;
            top: -8px;
            padding: 2px 10px;
            background-color: #1e3a5f;
            color: #00e5ff;
            border-radius: 5px;
            font-size: 12px;
            font-weight: bold;
        }
        """
    def update_texts(self, lang_service):
        """Cập nhật text trong advanced panel"""
        try:
            # Cập nhật group box titles
            if hasattr(self, 'basic_checks_group'):
                self.basic_checks_group.setTitle(
                    lang_service.get_text("basic_checks.title", "COMMON VULNERABILITY SCANS")
                )
            
            # Cập nhật button texts
            button_mapping = {
                self.btn_common_vulns: "scan_types.common_vulns",
                self.btn_xss: "scan_types.xss",
                self.btn_open_redirect: "scan_types.open_redirect",
                self.btn_directory: "scan_types.directory"
            }
            
            for button, key in button_mapping.items():
                if button:
                    button.setText(lang_service.get_text(key, button.text()))
            
            # Cập nhật URL label
            if hasattr(self, 'url_label'):
                self.url_label.setText(
                    lang_service.get_text("input_panel.placeholder", "Current URL:") + " "
                )
                
        except Exception as e:
            print(f"Error updating AdvancedScanPanel texts: {e}")