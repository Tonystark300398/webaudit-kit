"""Background thread for the advanced scans (common vulns, XSS, open redirect, directories)."""
from PyQt5.QtCore import pyqtSignal, QThread

try:
    from ..core.common_scanner import CommonScanner
    ADVANCED_SCAN_AVAILABLE = True
except ImportError as e:  # beautifulsoup4 missing
    print(f"Warning: advanced scanner unavailable: {e}")
    ADVANCED_SCAN_AVAILABLE = False


class AdvancedScanThread(QThread):
    """Runs CommonScanner in a background thread so the GUI stays responsive."""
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
            if not ADVANCED_SCAN_AVAILABLE:
                self.scan_error.emit("Thiếu thư viện beautifulsoup4 cho quét nâng cao!", self.scan_type)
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