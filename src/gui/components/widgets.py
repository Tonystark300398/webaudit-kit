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
            "directory": QCheckBox("Directory"),
            "server": QCheckBox("Server ẩn")
        }
        
        # Định dạng và thêm vào layout
        row, col = 0, 0
        for check in self.checks.values():
            check.setEnabled(False)
            check.setStyleSheet("font-size: 11px;")
            layout.addWidget(check, row, col)
            col += 1
            if col > 2:
                col = 0
                row += 1
    
    def update_checks(self, check_data):
        """Cập nhật trạng thái các checkbox"""
        for key, check_widget in self.checks.items():
            check_widget.setChecked(check_data.get(key, False))
            check_widget.setEnabled(True)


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
    """Progress bar hiển thị điểm bảo mật"""
    def __init__(self):
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        self.setRange(0, 100)
        self.setTextVisible(True)
        self.setFixedHeight(22)
        self.setStyleSheet(self.get_score_style())
    
    def get_score_style(self):
        return """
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
        """
    
    def update_score(self, score):
        """Cập nhật điểm số"""
        self.setValue(int(score))
        self.setFormat(f"{int(score)}%")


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
# Thêm vào cuối file components.py

