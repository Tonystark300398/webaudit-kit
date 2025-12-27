# gui/components.py
from PyQt5.QtWidgets import *
from PyQt5.QtCore import *
from PyQt5.QtGui import *

class MetricCard(QFrame):
    """Card hiển thị thông số bảo mật"""
    def __init__(self, title, value, color, icon=None):
        super().__init__()
        self.title = title
        self.value = value
        self.color = color
        self.icon = icon
        self.setObjectName("securityMetricCard")
        self.setFixedHeight(70)
        self.init_ui()
    
    def init_ui(self):
        # Security color mapping
        security_colors = {
            "#4CAF50": "#00e676",
            "#FF9800": "#ff9100",
            "#2196F3": "#2979ff",
            "#9C27B0": "#aa00ff"
        }
        
        card_color = security_colors.get(self.color, self.color)
        
        self.setStyleSheet(f"""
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
        """)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(1)
        
        # Icon mapping
        icon_map = {
            "ĐIỂM BẢO MẬT": "🛡️",
            "HTTPS": "🔒",
            "THỜI GIAN": "⏱️",
            "HTTP CODE": "📡"
        }
        
        icon = icon_map.get(self.title, "📊")
        
        # Title label
        title_label = QLabel(f"{icon} {self.title}")
        title_label.setObjectName("title")
        title_label.setAlignment(Qt.AlignCenter)
        title_label.setWordWrap(True)
        title_label.setMaximumHeight(16)
        
        # Value label
        self.value_label = QLabel(self.value)
        self.value_label.setObjectName("value")
        self.value_label.setAlignment(Qt.AlignCenter)
        
        layout.addWidget(title_label)
        layout.addWidget(self.value_label)
    
    def set_value(self, value):
        """Cập nhật giá trị hiển thị"""
        self.value_label.setText(str(value))
    def update_texts(self, lang_service):
        """Cập nhật tiêu đề theo ngôn ngữ"""
        try:
            # Lấy key dựa trên current_title
            title_mapping = {
                "ĐIỂM BẢO MẬT": "overview.metrics.security_score",
                "HTTPS": "overview.metrics.https",
                "THỜI GIAN": "overview.metrics.response_time", 
                "HTTP CODE": "overview.metrics.http_code"
            }
            
            current_title = self.title_label.text()
            key = title_mapping.get(current_title)
            
            if key:
                new_title = lang_service.get_text(key, current_title)
                self.title_label.setText(new_title.upper())
        except Exception as e:
            print(f"Error updating MetricCard texts: {e}")


class SecurityCheckList(QWidget):
    """Danh sách kiểm tra bảo mật"""
    def __init__(self):
        super().__init__()
        self.checks = {}
        self.init_ui()
    
    def init_ui(self):
        layout = QGridLayout(self)
        layout.setVerticalSpacing(8)
        layout.setHorizontalSpacing(15)
        
        # Tạo các checkbox cho các kiểm tra bảo mật
        self.checks = {
            "https": QCheckBox("HTTPS"),
            "hsts": QCheckBox("HSTS"),
            "xframe": QCheckBox("X-Frame"),
            "xcontent": QCheckBox("X-Content"),
            "csp": QCheckBox("CSP"),
            "referrer": QCheckBox("Referrer-Policy"),
            "permissions": QCheckBox("Permissions-Policy"),
            "xxss": QCheckBox("X-XSS-Protection"),
            "coop": QCheckBox("COOP"),
            "directory": QCheckBox("Directory"),
            "server": QCheckBox("Server hidden")
        }
        
        # Định dạng và thêm vào layout
        row, col = 0, 0
        columns_per_row = 4
        for key, check_widget in self.checks.items():
            check_widget.setEnabled(False)
            check_widget.setStyleSheet("""
                QCheckBox {
                    font-size: 11px;
                    font-weight: 500;
                }
                QCheckBox:checked {
                    color: #2E7D32;
                }
                QCheckBox:unchecked {
                    color: #666;
                }
            """)
        # Thêm tooltip cho từng checkbox
            tooltips = {
                "https": "Kết nối được mã hóa SSL/TLS",
                "hsts": "Strict-Transport-Security\nBuộc dùng HTTPS",
                "xframe": "X-Frame-Options\nChống clickjacking",
                "xcontent": "X-Content-Type-Options\nNgăn MIME sniffing",
                "csp": "Content-Security-Policy\nChống XSS và injection",
                "referrer": "Referrer-Policy\nKiểm soát thông tin referrer",
                "permissions": "Permissions-Policy\nKiểm soát tính năng browser",
                "xxss": "X-XSS-Protection\nBảo vệ XSS (legacy)",
                "coop": "Cross-Origin-Opener-Policy\nCách ly trang",
                "directory": "Tắt Directory Listing\nKhông lộ cấu trúc file",
                "server": "Ẩn Server Version\nTránh bị dò phiên bản"
            }
            
            check_widget.setToolTip(tooltips.get(key, ""))
            
            layout.addWidget(check_widget, row, col)
            col += 1
            if col >= columns_per_row:
                col = 0
                row += 1
    def update_checks(self, check_data):
        """Cập nhật trạng thái các checkbox"""
        for key, check_widget in self.checks.items():
            is_checked = check_data.get(key, False)
            check_widget.setChecked(is_checked)
            check_widget.setEnabled(True)
                
            # Tô màu theo trạng thái
            if is_checked:
                check_widget.setStyleSheet("""
                    QCheckBox {
                        font-size: 11px;
                        font-weight: bold;
                        color: #2E7D32;
                    }
                """)
            else:
                check_widget.setStyleSheet("""
                    QCheckBox {
                        font-size: 11px;
                        color: #D32F2F;
                    }
                """)
    def update_texts(self, lang_service):
        """Cập nhật text các checkbox"""
        try:
            checkbox_mapping = {
                'https': lang_service.get_text("security.checks.https", "HTTPS"),
                'hsts': lang_service.get_text("security.checks.hsts", "HSTS"),
                'xframe': lang_service.get_text("security.checks.xframe", "X-Frame"),
                'xcontent': lang_service.get_text("security.checks.xcontent", "X-Content"),
                'csp': lang_service.get_text("security.checks.csp", "CSP"),
                'referrer': lang_service.get_text("security.checks.referrer", "Referrer-Policy"),
                'permissions': lang_service.get_text("security.checks.permissions",
            "Permissions-Policy"),
                'xss_protection': lang_service.get_text("security.checks.xss_protection", "X-XSS-Protection"),
                'coop': lang_service.get_text("security.checks.coop", "COOP"),
                'directory': lang_service.get_text("security.checks.directory", "Directory"),
                'server': lang_service.get_text("security.checks.server", "Server ẩn")
            }
            for i in range(self.layout().count()):
                widget = self.layout().itemAt(i).widget()
                if isinstance(widget, QCheckBox):
                    text = widget.text().lower().replace(' ', '_').replace('-', '_')
                    for key, translation in checkbox_mapping.items():
                        if key in text:
                            widget.setText(translation)
                            break
        except Exception as e:
            print(f"Lỗi cập nhật SecurityCheckList: {e}")
class HeaderTable(QTableWidget):
    """Bảng hiển thị security headers"""
    def __init__(self):
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        self.setColumnCount(3)
        self.setHorizontalHeaderLabels(["Header", "Giá trị", "Trạng thái"])
        self.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.verticalHeader().setDefaultSectionSize(30)
        self.setMaximumHeight(200)
    
    def update_data(self, headers):
        """Cập nhật dữ liệu headers"""
        self.setRowCount(len(headers))
        
        for i, (header, value) in enumerate(headers.items()):
            # Header name
            self.setItem(i, 0, QTableWidgetItem(header))
            
            # Value (truncate if too long)
            display_value = value[:100] + "..." if value and len(value) > 100 else value or "Thiếu"
            self.setItem(i, 1, QTableWidgetItem(display_value))
            
            # Status with icon
            status_item = QTableWidgetItem()
            status_item.setTextAlignment(Qt.AlignCenter)
            
            if value:
                status_item.setText("✅")
                status_item.setForeground(QColor("#4CAF50"))
            else:
                status_item.setText("❌")
                status_item.setForeground(QColor("#F44336"))
            
            self.setItem(i, 2, status_item)


class ScanProgressBar(QProgressBar):
    """Progress bar với animation cho quét bảo mật"""
    def __init__(self):
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        self.setTextVisible(True)
        self.setVisible(False)
        self.setStyleSheet(self.get_scanning_style())
    
    def get_scanning_style(self):
        return """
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
        }
        """
    
    def start_animation(self):
        """Bắt đầu animation quét"""
        self.setVisible(True)
        self.setRange(0, 0)  # Indeterminate


class SecurityScoreProgress(QProgressBar):
    """Progress bar hiển thị điểm bảo mật theo phong cách pin điện thoại"""
    def __init__(self):
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        self.setRange(0, 100)
        self.setTextVisible(True)
        self.setFixedHeight(28)  # Cao hơn một chút
        self.setFormat("")  # Bỏ format mặc định
        self.update_score(0)  # Khởi tạo với 0%
    
    def update_score(self, score):
        """Cập nhật điểm số và màu sắc"""
        score_int = int(score)
        self.setValue(score_int)
        
        # Xác định màu sắc và text theo điểm
        color, text_color, text = self.get_score_info(score_int)
        
        # Tạo text hiển thị
        display_text = f"🔋 {score_int}% {text}"
        
        # Cập nhật style sheet động
        self.setStyleSheet(self.get_battery_style(color, text_color))
        self.setFormat(display_text)
    
    def get_score_info(self, score):
        """Xác định thông tin hiển thị theo điểm"""
        if score >= 90:
            return "#2ecc71", "#FFFFFF", "(Xuất sắc)"  # Xanh lá đậm
        elif score >= 80:
            return "#27ae60", "#FFFFFF", "(Rất tốt)"   # Xanh lá
        elif score >= 70:
            return "#3498db", "#FFFFFF", "(Tốt)"       # Xanh dương
        elif score >= 60:
            return "#f39c12", "#000000", "(Khá)"       # Cam
        elif score >= 50:
            return "#e67e22", "#000000", "(Trung bình)" # Cam đậm
        elif score >= 30:
            return "#e74c3c", "#FFFFFF", "(Yếu)"       # Đỏ
        else:
            return "#c0392b", "#FFFFFF", "(Rất yếu)"   # Đỏ đậm
    
    def get_battery_style(self, color, text_color):
        """Tạo style sheet cho pin điện thoại"""
        return f"""
        /* Nền progress bar */
        QProgressBar {{
            height: 28px;
            text-align: center;
            font-weight: 600;
            font-size: 11px;
            border: 2px solid #bdc3c7;
            border-radius: 8px;
            background: qlineargradient(
                x1:0, y1:0, x2:0, y2:1,
                stop:0 #f8f9fa, 
                stop:1 #e9ecef
            );
            color: {text_color};
            padding: 0px;
            margin: 0px;
        }}
        
        /* Phần đầy của pin */
        QProgressBar::chunk {{
            background: qlineargradient(
                x1:0, y1:0, x2:1, y2:0,
                stop:0 {color},
                stop:1 {self.adjust_brightness(color, 1.2)}
            );
            border-radius: 6px;
            border: 1px solid rgba(0,0,0,0.1);
        }}
        
        /* Text */
        QProgressBar::text {{
            font-weight: bold;
            font-size: 11px;
            padding-right: 5px;
        }}
        """
    
    def adjust_brightness(self, hex_color, factor):
        """Điều chỉnh độ sáng màu"""
        # Đơn giản: trả về màu sáng hơn
        if factor > 1:
            return "#ffffff"
        return hex_color
class InputPanel(QWidget):
    """Panel nhập URL và nút điều khiển"""
    def __init__(self, scan_callback, clear_callback):
        super().__init__()
        self.scan_callback = scan_callback
        self.clear_callback = clear_callback
        self.init_ui()
    
    def init_ui(self):
        layout = QHBoxLayout(self)
        layout.setContentsMargins(15, 8, 15, 8)
        
        # URL Label
        url_label = QLabel("URL:")
        url_label.setObjectName("inputLabel")
        
        # URL Input
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("https://example.com hoặc example.com")
        self.url_input.setObjectName("urlInput")
        self.url_input.setMinimumHeight(32)
        self.url_input.returnPressed.connect(self.scan_callback)
        
        # Scan Button
        self.scan_btn = QPushButton("🚀 Quét")
        self.scan_btn.setObjectName("primaryButton")
        self.scan_btn.setFixedWidth(85)
        self.scan_btn.setMinimumHeight(32)
        self.scan_btn.clicked.connect(self.scan_callback)

        # Clear Button
        self.clear_btn = QPushButton("🗑️ Xóa")
        self.clear_btn.setObjectName("secondaryButton")
        self.clear_btn.setFixedWidth(85)
        self.clear_btn.setMinimumHeight(32)
        self.clear_btn.clicked.connect(self.clear_callback)
        
        layout.addWidget(url_label)
        layout.addWidget(self.url_input, stretch=1)
        layout.addWidget(self.scan_btn)
        layout.addWidget(self.clear_btn)
    
    def get_url(self):
        """Lấy URL từ input"""
        return self.url_input.text().strip()
    
    def clear_url(self):
        """Xóa URL input"""
        self.url_input.clear()
    
    def set_scan_button_enabled(self, enabled):
        """Bật/tắt nút quét"""
        self.scan_btn.setEnabled(enabled)
    def update_texts(self, lang_service):
        """Cập nhật text theo ngôn ngữ"""
        try:
            # Cập nhật placeholder
            self.url_input.setPlaceholderText(
                lang_service.get_text("input_panel.placeholder", "Enter website URL")
            )
            
            # Cập nhật button texts
            self.scan_btn.setText(
                lang_service.get_text("input_panel.scan_button", "🔍 Scan Security")
            )
            
            self.clear_btn.setText(
                lang_service.get_text("input_panel.clear_button", "🗑️ Clear")
            )
            # Cập nhật scanning text
            if hasattr(self, 'scanning_text'):
                self.scanning_text = lang_service.get_text("input_panel.scanning_button", "Scanning...")
                
        except Exception as e:
            print(f"Error updating InputPanel texts: {e}")
    def set_title(self, title):
        self.title_label.setText(title)

    