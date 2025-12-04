# gui/themes.py

def get_security_theme():
    """Trả về stylesheet cho theme bảo mật"""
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
    #secondaryButton {
        background-color: #546e7a;
        color: white;
        border: 1px solid #78909c;
        border-radius: 6px;
        padding: 8px 16px;
        font-weight: 600;
        font-size: 11px;
    }
    #secondaryButton:hover {
        background-color: #78909c;
        border-color: #90a4ae;
    }
    """


def get_metric_card_style():
    """Trả về style cho metric card"""
    return """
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
    QLabel#title {
        font-weight: bold;
        font-size: 9px;
        color: #4a5568;
        background: transparent;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    QLabel#value {
        font-size: 14px;
        font-weight: bold;
        color: {color};
        background: transparent;
    }
    """


def get_header_style():
    """Trả về style cho header"""
    return """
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
    """


def get_status_bar_style():
    """Trả về style cho status bar"""
    return """
    QStatusBar {
        font-size: 10px;
        font-weight: 400;
    }
    """


def get_tab_widget_style():
    """Trả về style cho tab widget"""
    return """
    QTabBar::tab {
        padding: 6px 12px;
        margin-right: 2px;
        font-size: 11px;
    }
    """